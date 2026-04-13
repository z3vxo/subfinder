// Package argosdns logic
package argosdns

import (
	"context"
	"fmt"
	"net/http"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type argosError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

type argosResponse struct {
	Data []string `json:"data"`
	Meta struct {
		Total          int  `json:"total"`
		Page           int  `json:"page"`
		PerPage        int  `json:"per_page"`
		TotalPages     int  `json:"total_pages"`
		HasMore        bool `json:"has_more"`
		HasMoreThanMax bool `json:"has_more_than_max"`
	} `json:"meta"`
}

type Source struct {
	apiKeys   []string
	timeTaken time.Duration
	errors    int
	results   int
	requests  int
	skipped   bool
}

func (s *Source) Run(ctx context.Context, domain string, session *subscraping.Session) <-chan subscraping.Result {
	results := make(chan subscraping.Result)
	s.errors = 0
	s.results = 0
	s.requests = 0

	go func() {
		defer func(startTime time.Time) {
			s.timeTaken = time.Since(startTime)
			close(results)
		}(time.Now())

		randomApiKey := subscraping.PickRandom(s.apiKeys, s.Name())
		if randomApiKey == "" {
			s.skipped = true
			return
		}

		page := 1
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			url := fmt.Sprintf("https://www.argosdns.io/api/v1/subdomains?domain=%s&page=%d", domain, page)
			s.requests++
			resp, err := session.Get(ctx, url, "", map[string]string{
				"Authorization": "Bearer " + randomApiKey,
			})
			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				s.errors++
				session.DiscardHTTPResponse(resp)
				return
			}

			if resp.StatusCode != http.StatusOK {
				var apiErr argosError
				_ = jsoniter.NewDecoder(resp.Body).Decode(&apiErr)
				session.DiscardHTTPResponse(resp)
				results <- subscraping.Result{
					Source: s.Name(),
					Type:   subscraping.Error,
					Error:  fmt.Errorf("unexpected status %d: %s", resp.StatusCode, apiErr.Message),
				}
				s.errors++
				return
			}

			var response argosResponse
			err = jsoniter.NewDecoder(resp.Body).Decode(&response)
			session.DiscardHTTPResponse(resp)
			if err != nil {
				results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
				s.errors++
				return
			}

			for _, subdomain := range response.Data {
				select {
				case <-ctx.Done():
					return
				case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: subdomain}:
					s.results++
				}
			}

			if !response.Meta.HasMore {
				break
			}

			// most plans have a 1req/s rate limit
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			page++
		}
	}()

	return results
}

func (s *Source) Name() string {
	return "argosdns"
}

func (s *Source) HasRecursiveSupport() bool {
	return false
}

func (s *Source) IsDefault() bool {
	return false
}

func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.RequiredKey
}

func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == subscraping.RequiredKey
}

func (s *Source) AddApiKeys(keys []string) {
	s.apiKeys = keys
}

func (s *Source) Statistics() subscraping.Statistics {
	return subscraping.Statistics{
		Errors:    s.errors,
		Results:   s.results,
		Requests:  s.requests,
		TimeTaken: s.timeTaken,
		Skipped:   s.skipped,
	}
}
