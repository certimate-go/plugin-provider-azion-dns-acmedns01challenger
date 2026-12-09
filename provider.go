package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/azion"
)

const (
	providerType = "azion-dns"
	accessType   = "azion-dns"
)

type accessConfig struct {
	PersonalToken setting `json:"personalToken"`
}

func (c accessConfig) validate() error {
	if c.PersonalToken == "" {
		return fmt.Errorf("DNS access config requires %s", "personalToken")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	PageSize    setting `json:"pageSize"`
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"AZION_PERSONAL_TOKEN": string(access.PersonalToken),
		"AZION_PAGE_SIZE":      string(opts.PageSize),
		"AZION_HTTP_TIMEOUT":   string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["AZION_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
