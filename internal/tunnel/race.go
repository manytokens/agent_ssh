package tunnel

import (
	"context"
	"io"
	"slices"
	"time"
)

// fallbacks lists the PTY connections that this relay and jump host allow.
func (c Config) fallbacks() []string {
	if c.Jump == "" || c.Jump == "none" {
		return []string{viaRelay}
	}
	return []string{viaJump, viaRelay}
}

// ways lists how to connect, the preferred way first. While a PTY connection is
// preferred, the normal one is left out: where low priority packets get lost,
// it may well get online and fall silent soon after.
func (c Config) ways() []string {
	others := slices.DeleteFunc(c.fallbacks(), func(way string) bool { return way == c.Fallback })
	return append([]string{c.Fallback}, others...)
}

// HeadStart is how long one way to connect may take before the next one is
// tried beside it.
func (c Config) HeadStart() time.Duration {
	return time.Duration(c.ConnectTimeout) * time.Second / 2
}

// outcome tells how a race has ended.
type outcome struct {
	way    string // the one that was online, or that err is about
	online bool
	err    error
	// silent tells that the preferred way got no answer.
	silent bool
	// unanswered tells that a connection was given up without an answer, so
	// the relay may have given it the port.
	unanswered bool
}

// race connects in the preferred way. While that takes long, or when it gets no
// answer, the next way starts beside it, and the first to get online ends the
// others. It returns when that connection ends or when all of them have failed.
//
// They all ask for the same port, which the relay gives to one of them only. If
// that one then gets no further, race ends it and reports the refusal of the
// other, so that the caller can take the port back.
func race(ctx context.Context, c Config, diagnostics io.Writer, also func(way string), ready func(way, socket string)) outcome {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type event struct {
		way, socket string
		err         error
	}
	ways := c.ways()
	won, ended := make(chan event, len(ways)), make(chan event, len(ways))
	stops := map[string]context.CancelFunc{}
	start := func(way string) {
		attempt := c
		attempt.Fallback = way
		own, stop := context.WithCancel(ctx)
		stops[way] = stop
		go func() {
			err := once(own, attempt, diagnostics, func(socket string) { won <- event{way: way, socket: socket} })
			ended <- event{way: way, err: err}
		}()
	}
	next := time.NewTimer(c.HeadStart())
	defer next.Stop()
	patience := time.NewTimer(0)
	patience.Stop()
	defer patience.Stop()
	started, running := 1, 1
	more := func() {
		next.Stop()
		if started == len(ways) {
			return
		}
		also(ways[started])
		start(ways[started])
		started++
		running++
		next.Reset(c.HeadStart())
	}
	result := outcome{way: ways[0]}
	refused, over := false, false
	start(ways[0])
	for running > 0 {
		select {
		case <-next.C:
			more()
		case <-patience.C:
			over = true
			cancel()
		case e := <-won:
			if over || result.online {
				continue
			}
			result = outcome{way: e.way, online: true}
			next.Stop()
			patience.Stop()
			for way, stop := range stops {
				if way != e.way {
					stop()
				}
			}
			ready(e.way, e.socket)
		case e := <-ended:
			running--
			if result.online {
				if e.way == result.way {
					result.err = e.err
				}
				continue
			}
			isSilent := e.err != nil && silent(e.err.Error())
			switch {
			case forwardingFailed(e.err, c.RemotePort):
				// Another of these connections may have the port and be ready soon.
				if !refused {
					refused, result.way, result.err = true, e.way, e.err
				}
				next.Stop()
				patience.Reset(c.HeadStart() / 2)
				continue
			case over || isSilent:
				result.unanswered = true
			}
			if e.way == ways[0] {
				result.silent = isSilent || over
				if !refused {
					result.err = e.err
				}
			}
			if !refused && !over && (isSilent || e.way != "") {
				more()
			} else if e.way == "" {
				next.Stop() // the relay's answer would be the same for the others
			}
		}
	}
	return result
}
