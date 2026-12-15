package swarm

import (
	"errors"
	"reflect"
	"testing"
)

func TestCompileRejectsInvalidPlans(t *testing.T) {
	cases := []struct {
		name  string
		tasks []Task
		limit int
	}{
		{"empty", nil, 1},
		{"zero capacity", []Task{{ID: "a"}}, 0},
		{"capacity above ceiling", []Task{{ID: "a"}}, 129},
		{"malformed id", []Task{{ID: "a/b"}}, 1},
		{"duplicate id", []Task{{ID: "a"}, {ID: "a"}}, 1},
		{"missing dependency", []Task{{ID: "a", DependsOn: []string{"b"}}}, 1},
		{"duplicate dependency", []Task{{ID: "a"}, {ID: "b", DependsOn: []string{"a", "a"}}}, 1},
		{"self dependency", []Task{{ID: "a", DependsOn: []string{"a"}}}, 1},
		{"cycle", []Task{{ID: "a", DependsOn: []string{"b"}}, {ID: "b", DependsOn: []string{"a"}}}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := Compile(c.tasks, c.limit); !errors.Is(err, ErrInvalidPlan) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestReadyDeterministicAndBounded(t *testing.T) {
	tasks := []Task{{ID: "d", DependsOn: []string{"a", "b"}}, {ID: "c"}, {ID: "b"}, {ID: "a"}, {ID: "e"}}
	for _, limit := range []int{1, 4} {
		t.Run(map[int]string{1: "one", 4: "four"}[limit], func(t *testing.T) {
			p, err := Compile(tasks, limit)
			if err != nil {
				t.Fatal(err)
			}
			states := map[string]State{"a": Pending, "b": Pending, "c": Pending, "d": Pending, "e": Pending}
			want := []string{"a", "b", "c", "e"}[:limit]
			got, err := p.Ready(states, false)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, %v want %v", got, err, want)
			}
			states["a"] = Running
			got, err = p.Ready(states, false)
			want = []string{"b", "c", "e"}[:limit-1]
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, %v want %v", got, err, want)
			}
			states["a"], states["b"] = Succeeded, Succeeded
			got, err = p.Ready(states, false)
			want = []string{"c", "d", "e"}
			if limit == 1 {
				want = want[:1]
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, %v want %v", got, err, want)
			}
		})
	}
}

func TestReadyFailsClosed(t *testing.T) {
	p, err := Compile([]Task{{ID: "a"}, {ID: "b", DependsOn: []string{"a"}}, {ID: "c"}}, 1)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		states  map[string]State
		paused  bool
		invalid bool
		want    []string
	}{
		{"paused", map[string]State{"a": Pending, "b": Pending, "c": Pending}, true, false, []string{}},
		{"unknown blocks new work", map[string]State{"a": Unknown, "b": Pending, "c": Pending}, false, false, []string{}},
		{"failed dependency", map[string]State{"a": Failed, "b": Pending, "c": Pending}, false, false, []string{"c"}},
		{"cancelled dependency", map[string]State{"a": Cancelled, "b": Pending, "c": Pending}, false, false, []string{"c"}},
		{"missing state", map[string]State{"a": Pending, "b": Pending}, false, true, nil},
		{"foreign state", map[string]State{"a": Pending, "b": Pending, "x": Pending}, false, true, nil},
		{"invalid enum", map[string]State{"a": "BAD", "b": Pending, "c": Pending}, false, true, nil},
		{"over capacity", map[string]State{"a": Running, "b": Pending, "c": Running}, false, true, nil},
		{"premature child", map[string]State{"a": Pending, "b": Running, "c": Pending}, false, true, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := p.Ready(c.states, c.paused)
			if c.invalid {
				if !errors.Is(err, ErrInvalidSnapshot) || got != nil {
					t.Fatalf("got %v, %v", got, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %v, %v want %v", got, err, c.want)
			}
		})
	}
}

func TestCompileCopiesInput(t *testing.T) {
	tasks := []Task{{ID: "a"}, {ID: "b", DependsOn: []string{"a"}}}
	p, err := Compile(tasks, 2)
	if err != nil {
		t.Fatal(err)
	}
	tasks[1].DependsOn[0] = "b"
	tasks[0].ID = "x"
	got, err := p.Ready(map[string]State{"a": Pending, "b": Pending}, false)
	if err != nil || !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("got %v, %v", got, err)
	}
}
