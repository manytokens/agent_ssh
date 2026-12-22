package toolrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
)

func mcpCalls(t *testing.T, input string) (responses []map[string]any, ran [][]string) {
	t.Helper()
	var mu sync.Mutex
	var out bytes.Buffer
	err := ServeMCP(context.Background(), strings.NewReader(input), &out, io.Discard, func(_ context.Context, args []string, _ io.Reader, _, _ io.Writer) error {
		mu.Lock()
		defer mu.Unlock()
		ran = append(ran, args)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for d := json.NewDecoder(&out); d.More(); {
		var r map[string]any
		if err := d.Decode(&r); err != nil {
			t.Fatal(err)
		}
		responses = append(responses, r)
	}
	return responses, ran
}

// An ignored argument would run a command its caller only wanted to preview.
func TestUnknownArgumentsAreRejected(t *testing.T) {
	for _, tc := range []struct{ tool, arguments, name string }{
		{"run", `{"command":"rm x","dryRun":true}`, "dryRun"},
		{"run", `{"command":"x","cwd":"/tmp"}`, "cwd"},
		{"run", `{"command":"x","path":"/tmp"}`, "path"},
		{"info", `{"command":"x"}`, "command"},
	} {
		got, ran := mcpCalls(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tc.tool, tc.arguments)+"\n")
		if len(ran) != 0 || len(got) != 1 {
			t.Fatalf("%v: ran %v, answered %v", tc, ran, got)
		}
		e, _ := got[0]["error"].(map[string]any)
		if e["code"] != float64(-32602) || !strings.Contains(fmt.Sprint(e["message"]), `"`+tc.name+`"`) {
			t.Fatalf("%v: %v", tc, got[0])
		}
	}
	_, ran := mcpCalls(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run","_meta":{"progressToken":1},"arguments":{"command":"x y","argv":["--timeout","5s"],"dry_run":true}}}`)
	if len(ran) != 1 || !slices.Equal(ran[0], []string{"dry-run", "run", "--timeout", "5s", "x y"}) {
		t.Fatal(ran)
	}
	// Tools without arguments may omit the member.
	if _, ran = mcpCalls(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"info"}}`+"\n"); len(ran) != 1 {
		t.Fatal(ran)
	}
}

func TestSchemaListsAcceptedArguments(t *testing.T) {
	for _, tool := range toolsList() {
		m := tool.(map[string]any)
		properties := m["inputSchema"].(map[string]any)["properties"].(map[string]any)
		if len(properties) != len(accepts(m["name"].(string))) {
			t.Fatalf("%v: schema %v", m["name"], properties)
		}
		for _, name := range accepts(m["name"].(string)) {
			if properties[name] == nil {
				t.Fatalf("%v: no %s", m["name"], name)
			}
		}
	}
}

func TestOversizedRequestDoesNotEndTheServer(t *testing.T) {
	long := `{"jsonrpc":"2.0","id":1,"method":"ping","params":"` + strings.Repeat("x", requestLimit) + "\"}\n"
	got, _ := mcpCalls(t, long+"\n"+`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if len(got) != 2 || got[0]["error"] == nil || got[0]["id"] != nil || got[1]["id"] != float64(2) || got[1]["result"] == nil {
		t.Fatal(got)
	}
}
