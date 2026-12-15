// Package swarm provides deterministic planning only. It neither reserves nor
// launches work. Callers must verify scope, authority and resource budgets and
// atomically reserve tasks against the current durable state before dispatch.
package swarm

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
)

const (
	MaxParallel = 128
	MaxTasks    = 1024
	MaxEdges    = 16384
)

var (
	ErrInvalidPlan     = errors.New("invalid swarm plan")
	ErrInvalidSnapshot = errors.New("invalid swarm snapshot")
	taskID             = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
)

type Task struct {
	ID        string
	DependsOn []string
}

type State string

const (
	Pending   State = "PENDING"
	Running   State = "RUNNING"
	Succeeded State = "SUCCEEDED"
	Failed    State = "FAILED"
	Cancelled State = "CANCELLED"
	Unknown   State = "UNKNOWN"
)

// Plan owns a copy of the validated graph; callers cannot mutate its order.
type Plan struct {
	ids   []string
	deps  map[string][]string
	limit int
}

// Compile validates a bounded DAG and fixes a deterministic candidate order.
func Compile(tasks []Task, limit int) (*Plan, error) {
	if limit < 1 || limit > MaxParallel || len(tasks) < 1 || len(tasks) > MaxTasks {
		return nil, ErrInvalidPlan
	}
	p := &Plan{deps: make(map[string][]string, len(tasks)), limit: limit}
	edges := 0
	for _, task := range tasks {
		if !taskID.MatchString(task.ID) {
			return nil, fmt.Errorf("%w: task ID", ErrInvalidPlan)
		}
		if _, exists := p.deps[task.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate task", ErrInvalidPlan)
		}
		if len(task.DependsOn) > MaxEdges-edges {
			return nil, fmt.Errorf("%w: edge limit", ErrInvalidPlan)
		}
		edges += len(task.DependsOn)
		p.ids = append(p.ids, task.ID)
		p.deps[task.ID] = append([]string(nil), task.DependsOn...)
	}
	sort.Strings(p.ids)
	indegree := make(map[string]int, len(tasks))
	children := make(map[string][]string, len(tasks))
	queue := make([]string, 0, len(tasks))
	for _, id := range p.ids {
		seen := make(map[string]bool, len(p.deps[id]))
		for _, dep := range p.deps[id] {
			if _, exists := p.deps[dep]; !exists || dep == id || seen[dep] {
				return nil, fmt.Errorf("%w: dependency of %s", ErrInvalidPlan, id)
			}
			seen[dep] = true
			children[dep] = append(children[dep], id)
		}
		indegree[id] = len(seen)
		if len(seen) == 0 {
			queue = append(queue, id)
		}
	}
	for i := 0; i < len(queue); i++ {
		for _, child := range children[queue[i]] {
			indegree[child]--
			if indegree[child] == 0 {
				queue = append(queue, child)
			}
		}
	}
	if len(queue) != len(tasks) {
		return nil, fmt.Errorf("%w: cycle", ErrInvalidPlan)
	}
	return p, nil
}

// Ready returns only candidate IDs, never a dispatch permit. The complete
// snapshot must come from the same plan and durable authority. UNKNOWN blocks
// all new work until reconciliation; paused also represents a stopped parent.
// Callers must serialize reservation and recheck current authorization.
func (p *Plan) Ready(states map[string]State, paused bool) ([]string, error) {
	if p == nil || p.limit < 1 || len(p.ids) == 0 || len(states) != len(p.ids) {
		return nil, ErrInvalidSnapshot
	}
	active := 0
	uncertain := false
	for _, id := range p.ids {
		state, exists := states[id]
		if !exists {
			return nil, ErrInvalidSnapshot
		}
		switch state {
		case Running:
			active++
		case Unknown:
			active++
			uncertain = true
		case Pending, Succeeded, Failed, Cancelled:
		default:
			return nil, ErrInvalidSnapshot
		}
		if state == Running || state == Succeeded || state == Unknown {
			for _, dep := range p.deps[id] {
				if states[dep] != Succeeded {
					return nil, ErrInvalidSnapshot
				}
			}
		}
	}
	if active > p.limit {
		return nil, ErrInvalidSnapshot
	}
	ready := []string{}
	if paused || uncertain {
		return ready, nil
	}
	for _, id := range p.ids {
		if len(ready) == p.limit-active {
			break
		}
		if states[id] != Pending {
			continue
		}
		eligible := true
		for _, dep := range p.deps[id] {
			if states[dep] != Succeeded {
				eligible = false
				break
			}
		}
		if eligible {
			ready = append(ready, id)
		}
	}
	return ready, nil
}
