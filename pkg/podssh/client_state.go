package podssh

import (
	"sync"

	"xiaoshiai.cn/kube-ssh/pkg/podssh/backend"
)

// clientState owns connection-scoped forwards.
type clientState struct {
	mu             sync.Mutex
	closed         bool
	remoteForwards map[remoteForwardBind]backend.RemoteForward
	x11Forwards    map[*sessionX11Forward]struct{}
}

func newClientState() *clientState {
	return &clientState{
		remoteForwards: make(map[remoteForwardBind]backend.RemoteForward),
		x11Forwards:    make(map[*sessionX11Forward]struct{}),
	}
}

func (s *clientState) AddRemoteForward(bind remoteForwardBind, forward backend.RemoteForward) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if _, exists := s.remoteForwards[bind]; exists {
		return false
	}
	s.remoteForwards[bind] = forward
	return true
}

func (s *clientState) RemoveRemoteForward(bind remoteForwardBind) (backend.RemoteForward, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	forward, ok := s.remoteForwards[bind]
	if ok {
		delete(s.remoteForwards, bind)
	}
	return forward, ok
}

func (s *clientState) AddX11Forward(forward *sessionX11Forward) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.x11Forwards[forward] = struct{}{}
	return true
}

func (s *clientState) RemoveX11Forward(forward *sessionX11Forward) {
	s.mu.Lock()
	delete(s.x11Forwards, forward)
	s.mu.Unlock()
}

func (s *clientState) Close() {
	var remote []backend.RemoteForward
	var x11 []*sessionX11Forward

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for _, forward := range s.remoteForwards {
		remote = append(remote, forward)
	}
	s.remoteForwards = nil
	for forward := range s.x11Forwards {
		x11 = append(x11, forward)
	}
	s.x11Forwards = nil
	s.mu.Unlock()

	for _, forward := range remote {
		_ = forward.Close()
	}
	for _, forward := range x11 {
		forward.Close()
	}
}
