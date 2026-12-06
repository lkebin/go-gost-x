package dns

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	resolver_util "github.com/go-gost/x/internal/util/resolver"
)

// blockingExchanger blocks every exchange until released, tracking concurrency.
type blockingExchanger struct {
	release  chan struct{}
	inflight atomic.Int64
	maxSeen  atomic.Int64
}

func (e *blockingExchanger) Exchange(_ context.Context, msg []byte) ([]byte, error) {
	cur := e.inflight.Add(1)
	for {
		old := e.maxSeen.Load()
		if cur <= old || e.maxSeen.CompareAndSwap(old, cur) {
			break
		}
	}
	<-e.release
	e.inflight.Add(-1)
	q := new(dns.Msg)
	if err := q.Unpack(msg); err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	r.SetReply(q)
	return r.Pack()
}

func (e *blockingExchanger) String() string { return "blocking" }

// 风暴闸门：并发上游交换不得超过上限，超额立即失败，绝不阻塞。
func TestExchangeGateBoundsConcurrency(t *testing.T) {
	h := newTestHandler()
	h.cache = resolver_util.NewCache().WithLogger(nopLog())
	ex := &blockingExchanger{release: make(chan struct{})}

	const n = 40
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			mq := new(dns.Msg)
			mq.SetQuestion(fmt.Sprintf("h%d.test.", i), dns.TypeA)
			_, errs[i] = h.exchange(context.Background(), ex, mq)
		}(i)
	}

	// 等到局面稳定：上限个在途 + 其余全部快速失败
	deadline := time.Now().Add(2 * time.Second)
	busy := func() int {
		c := 0
		for _, err := range errs {
			if errors.Is(err, ErrExchangeBusy) {
				c++
			}
		}
		return c
	}
	for time.Now().Before(deadline) {
		if ex.inflight.Load() == int64(maxConcurrentExchanges) && busy() == n-maxConcurrentExchanges {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := ex.inflight.Load(); got != int64(maxConcurrentExchanges) {
		t.Fatalf("inflight = %d, want %d", got, maxConcurrentExchanges)
	}
	if got := busy(); got != n-maxConcurrentExchanges {
		t.Fatalf("fast failures = %d, want %d", got, n-maxConcurrentExchanges)
	}
	if got := InflightExchanges(); got != int64(maxConcurrentExchanges) {
		t.Fatalf("gauge = %d, want %d", got, maxConcurrentExchanges)
	}

	close(ex.release)
	wg.Wait()

	if got := ex.maxSeen.Load(); got > int64(maxConcurrentExchanges) {
		t.Fatalf("max concurrent exchanges = %d, over the cap %d", got, maxConcurrentExchanges)
	}
	if got := InflightExchanges(); got != 0 {
		t.Fatalf("gauge after drain = %d, want 0", got)
	}
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else if !errors.Is(err, ErrExchangeBusy) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if ok != maxConcurrentExchanges {
		t.Fatalf("succeeded = %d, want %d", ok, maxConcurrentExchanges)
	}
}

// busy 必须映射为 SERVFAIL 应答（客户端快速重试），其它错误原样传递。
func TestExchangeErrorReply(t *testing.T) {
	mq := new(dns.Msg)
	mq.SetQuestion("example.test.", dns.TypeA)

	reply, err := exchangeErrorReply(mq, ErrExchangeBusy)
	if err != nil {
		t.Fatalf("busy should produce a reply, got error: %v", err)
	}
	if reply == nil || reply.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got %+v", reply)
	}
	if !reply.Response || reply.Id != mq.Id {
		t.Fatal("reply must be a response matching the query id")
	}

	other := errors.New("upstream exploded")
	reply, err = exchangeErrorReply(mq, other)
	if reply != nil || !errors.Is(err, other) {
		t.Fatalf("other errors must pass through, got reply=%v err=%v", reply, err)
	}
}