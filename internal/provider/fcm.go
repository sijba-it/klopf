package provider

import (
	"context"
	"errors"
)

// FCM is the Android provider. TODO: Firebase Cloud Messaging HTTP v1
// (POST https://fcm.googleapis.com/v1/projects/<id>/messages:send, OAuth2 service-account
// token). Until implemented it fails loudly rather than dropping messages.
type FCM struct{}

func (FCM) Send(context.Context, Target, Notification) error {
	return errors.New("fcm: not implemented yet")
}
