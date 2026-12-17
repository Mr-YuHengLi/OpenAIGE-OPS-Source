//go:build !linux

package panel

import (
	"context"
	"errors"
)

func (*Handler) EnableTour(context.Context, string) error {
	return errors.New("tour control requires a Linux peer-credential socket")
}
