package oauth2

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// mockTokenSource is a mock oauth2.TokenSource that counts calls and can introduce delay.
type mockTokenSource struct {
	calls      int32
	tokenFunc  func() (*oauth2.Token, error)
	delay      time.Duration
}

func (m *mockTokenSource) Token() (*oauth2.Token, error) {
	atomic.AddInt32(&m.calls, 1)
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	return m.tokenFunc()
}

func TestSmartTokenSource_Deduplicate(t *testing.T) {
	targetToken := &oauth2.Token{
		AccessToken:  "new-access-token",
		TokenType:    "Bearer",
		RefreshToken: "new-refresh-token",
		Expiry:       time.Now().Add(1 * time.Hour),
	}

	mock := &mockTokenSource{
		delay: 50 * time.Millisecond,
		tokenFunc: func() (*oauth2.Token, error) {
			return targetToken, nil
		},
	}

	smart := NewSmartTokenSource(mock)

	const numGoroutines = 20
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	tokens := make([]*oauth2.Token, numGoroutines)
	errs := make([]error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(idx int) {
			defer wg.Done()
			tok, err := smart.Token()
			tokens[idx] = tok
			errs[idx] = err
		}(i)
	}

	wg.Wait()

	calls := atomic.LoadInt32(&mock.calls)
	if calls != 1 {
		t.Errorf("expected exactly 1 call to base TokenSource, got %d", calls)
	}

	for i := 0; i < numGoroutines; i++ {
		if errs[i] != nil {
			t.Errorf("goroutine %d returned error: %v", i, errs[i])
		}
		if tokens[i] == nil {
			t.Errorf("goroutine %d returned nil token", i)
			continue
		}
		if tokens[i].AccessToken != "new-access-token" {
			t.Errorf("goroutine %d got unexpected token: %v", i, tokens[i])
		}
	}
}

func TestSmartTokenSource_NoRegressionValidToken(t *testing.T) {
	validToken := &oauth2.Token{
		AccessToken:  "valid-token",
		Expiry:       time.Now().Add(1 * time.Hour),
	}

	mock := &mockTokenSource{
		tokenFunc: func() (*oauth2.Token, error) {
			return nil, errors.New("should not be called")
		},
	}

	smart := NewSmartTokenSource(mock)
	smart.cachedTok = validToken

	tok, err := smart.Token()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tok.AccessToken != "valid-token" {
		t.Errorf("expected valid-token, got %s", tok.AccessToken)
	}
	if atomic.LoadInt32(&mock.calls) != 0 {
		t.Errorf("base token source should not have been called")
	}
}

func TestSmartTokenSource_ContextCancellation(t *testing.T) {
	blockChan := make(chan struct{})
	mock := &mockTokenSource{
		tokenFunc: func() (*oauth2.Token, error) {
			<-blockChan
			return &oauth2.Token{AccessToken: "token"}, nil
		},
	}

	smart := NewSmartTokenSource(mock)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err := smart.TokenContext(ctx)
	if err == nil {
		t.Fatal("expected error due to context cancellation/timeout, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected context.DeadlineExceeded, got %v", err)
	}

	close(blockChan)
}
