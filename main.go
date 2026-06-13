package oauth2

import (
	"context"
	"sync"

	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"
)

// SmartTokenSource wraps a base oauth2.TokenSource to prevent concurrent token refreshes.
type SmartTokenSource struct {
	baseSource oauth2.TokenSource
	mu         sync.RWMutex
	cachedTok  *oauth2.Token
	sfGroup    singleflight.Group
}

// NewSmartTokenSource creates a new SmartTokenSource.
func NewSmartTokenSource(base oauth2.TokenSource) *SmartTokenSource {
	return &SmartTokenSource{
		baseSource: base,
	}
}

// Token returns a valid token, refreshing it if necessary.
// It deduplicates concurrent refresh attempts.
func (s *SmartTokenSource) Token() (*oauth2.Token, error) {
	return s.TokenContext(context.Background())
}

// TokenContext returns a valid token, respecting context cancellation.
func (s *SmartTokenSource) TokenContext(ctx context.Context) (*oauth2.Token, error) {
	s.mu.RLock()
	tok := s.cachedTok
	s.mu.RUnlock()

	// If token is still valid, return it immediately without locking
	if tok != nil && tok.Valid() {
		return tok, nil
	}

	// Deduplicate concurrent refresh attempts
	ch := s.sfGroup.DoChan("refresh", func() (interface{}, error) {
		// Double-check validity inside the singleflight lock
		s.mu.RLock()
		tok = s.cachedTok
		s.mu.RUnlock()
		if tok != nil && tok.Valid() {
			return tok, nil
		}

		// Perform the actual refresh call
		newTok, err := s.baseSource.Token()
		if err != nil {
			return nil, err
		}

		s.mu.Lock()
		s.cachedTok = newTok
		s.mu.Unlock()

		return newTok, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*oauth2.Token), nil
	}
}
