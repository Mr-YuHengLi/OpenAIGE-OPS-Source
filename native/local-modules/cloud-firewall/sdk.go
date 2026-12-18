package cloudfirewall

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	sdk "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	"github.com/alibabacloud-go/tea/dara"
	credentials "github.com/aliyun/credentials-go/credentials"
)

type sdkRPC struct {
	region string
	client *sdk.Client
}

var roleName = regexp.MustCompile("^[A-Za-z0-9.@_-]{1,64}$")

// InstanceRoleRPC explicitly selects the named ECS role with IMDSv1 fallback
// disabled. Construction performs no authority discovery and must not be called
// until an operator configures the dedicated role in the local deployment.
func InstanceRoleRPC(region, role string) (RPC, error) {
	if !regionID.MatchString(region) || !roleName.MatchString(role) {
		return nil, ErrScope
	}
	c, e := credentials.NewCredential((&credentials.Config{}).SetType("ecs_ram_role").SetRoleName(role).SetDisableIMDSv1(true))
	if e != nil {
		return nil, errors.New("unable to initialize configured instance role")
	}
	return withSDK(region, c)
}
func pointer[T any](v T) *T { return &v }
func withSDK(region string, c credentials.Credential) (RPC, error) {
	if !regionID.MatchString(region) || c == nil {
		return nil, ErrScope
	}
	endpoint := "ecs." + region + ".aliyuncs.com"
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, ServerName: endpoint},
		TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second,
	}
	httpClient := &http.Client{
		Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	got, e := sdk.NewClient(&openapi.Config{Credential: c, Endpoint: &endpoint, RegionId: &region,
		Protocol: pointer("HTTPS"), HttpClient: &pinClient{endpoint, httpClient}})
	if e != nil {
		return nil, errors.New("unable to initialize regional ECS client")
	}
	return &sdkRPC{region, got}, nil
}

type pinClient struct {
	endpoint string
	c        *http.Client
}
type cappedBody struct {
	io.ReadCloser
	left int64
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, errors.New("ECS response exceeded size limit")
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, e := b.ReadCloser.Read(p)
	b.left -= int64(n)
	return n, e
}
func (c *pinClient) Call(r *http.Request, _ *http.Transport) (*http.Response, error) {
	if r.URL == nil || r.URL.Scheme != "https" || r.URL.Host != c.endpoint ||
		(r.Host != "" && r.Host != c.endpoint) || r.URL.User != nil || r.URL.EscapedPath() != "/" {
		return nil, ErrScope
	}
	ans, e := c.c.Do(r)
	if e != nil {
		return nil, e
	}
	if ans.StatusCode >= 300 && ans.StatusCode < 400 {
		_ = ans.Body.Close()
		return nil, ErrScope
	}
	ans.Body = &cappedBody{ReadCloser: ans.Body, left: 8 << 20}
	return ans, nil
}
func (r *sdkRPC) Request(ctx context.Context, action string, args map[string]string) ([]byte, error) {
	if args["RegionId"] != r.region {
		return nil, ErrScope
	}
	switch action {
	case "DescribeInstances", "DescribeNetworkInterfaces", "DescribeSecurityGroupAttribute", "AuthorizeSecurityGroup", "RevokeSecurityGroup":
	default:
		return nil, ErrScope
	}
	q := make(map[string]*string, len(args))
	for k, v := range args {
		q[k] = pointer(v)
	}
	got, e := r.client.CallApiWithCtx(ctx, &openapi.Params{
		Action: &action, Version: pointer("2014-05-26"), Protocol: pointer("HTTPS"), Pathname: pointer("/"),
		Method: pointer("POST"), AuthType: pointer("AK"), BodyType: pointer("json"), ReqBodyType: pointer("formData"), Style: pointer("RPC"),
	}, &openapi.OpenApiRequest{Query: q}, &dara.RuntimeOptions{
		ReadTimeout: pointer(6000), ConnectTimeout: pointer(4000), Autoretry: pointer(false), IgnoreSSL: pointer(false),
	})
	// SDK/cloud errors may include response internals. Keep material and request URL
	// outside panel logs, and never expose it in the browser.
	if e != nil {
		return nil, fmt.Errorf("signed ECS operation rejected or unavailable")
	}
	b, ok := got["body"]
	if !ok || b == nil {
		return nil, errResponse
	}
	return json.Marshal(b)
}
