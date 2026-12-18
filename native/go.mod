module openaige/ops

go 1.26.0

require (
	github.com/coder/websocket v1.8.15
	golang.org/x/crypto v0.60.0
)

require golang.org/x/sys v0.50.0

require openaige.dev/ops v0.0.0

replace openaige.dev/ops => ./local-modules/gate

require github.com/alibabacloud-go/darabonba-openapi/v2 v2.2.7 // indirect

require github.com/alibabacloud-go/tea v1.5.4 // indirect

require github.com/aliyun/credentials-go v1.4.15 // indirect

require github.com/alibabacloud-go/alibabacloud-gateway-spi v0.0.5 // indirect

require github.com/alibabacloud-go/debug v1.0.1 // indirect

require github.com/alibabacloud-go/tea-utils/v2 v2.0.10 // indirect

require github.com/clbanning/mxj/v2 v2.7.0 // indirect

require github.com/gorilla/websocket v1.5.3 // indirect

require github.com/json-iterator/go v1.1.12 // indirect

require github.com/modern-go/concurrent v0.0.0-20180306012644-bacd9c7ef1dd // indirect

require github.com/modern-go/reflect2 v1.0.2 // indirect

require github.com/tjfoc/gmsm v1.4.1 // indirect

require golang.org/x/net v0.64.0 // indirect

require gopkg.in/ini.v1 v1.67.0 // indirect

require openaige.dev/cloud-firewall v0.0.0

replace openaige.dev/cloud-firewall => ./local-modules/cloud-firewall
