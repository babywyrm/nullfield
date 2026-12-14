package policy

import (
	"fmt"
	"net"
	"net/netip"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/ext"
)

// celCostLimit bounds one evaluation. Expressions are operator-written but
// iterate over caller-supplied arguments, so a nested comprehension would
// otherwise cost whatever the caller makes it.
const celCostLimit = 1_000_000

var celEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("request", cel.MapType(cel.StringType, cel.DynType)),
		ext.Network(),
	)
})

func compileCEL(expr string) (cel.Program, error) {
	env, err := celEnv()
	if err != nil {
		return nil, err
	}
	ast, iss := env.Compile(expr)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("must evaluate to a bool, not %s (compare with == true for a boolean argument)", ast.OutputType())
	}
	return env.Program(ast, cel.CostLimit(celCostLimit))
}

// celInput is the vocabulary an expression sees. identity, run, action and
// params are absent, not null, when the call has none; test with
// has(request.identity).
func celInput(req Request) map[string]any {
	r := map[string]any{
		"method":    req.Method,
		"tool":      req.ToolName,
		"arguments": nonNilMap(req.Arguments),
		"transport": req.Transport,
		"target":    req.Target,
		"target_ip": parseTargetIP(req.Target),
		"operation": req.Operation,
	}
	if id := req.Identity; id != nil {
		r["identity"] = map[string]any{
			"subject":  id.Subject,
			"issuer":   id.Issuer,
			"type":     string(id.Type),
			"provider": id.Provider,
			"scopes":   append([]string{}, id.Scopes...),
			"groups":   append([]string{}, id.Groups...),
			"claims":   nonNilMap(id.Claims),
		}
	}
	if req.Action != "" {
		params := make(map[string]any, len(req.Params))
		for k, v := range req.Params {
			params[k] = v
		}
		r["action"], r["params"] = req.Action, params
	}
	if run := req.Run; run != nil {
		presenter := run.Presenter
		if presenter == "" {
			presenter = run.Workload
		}
		r["run"] = map[string]any{
			"id":        run.ID,
			"workload":  run.Workload,
			"presenter": presenter,
			"context":   nonNilMap(run.Context),
		}
	}
	if in := req.Intent; in != nil {
		r["intent"] = map[string]any{
			"jti":      in.ID,
			"issuer":   in.Issuer,
			"model":    in.Model,
			"run_id":   in.RunID,
			"workload": in.Workload,
		}
	}
	return map[string]any{"request": r}
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func parseTargetIP(target string) string {
	if target == "" {
		return ""
	}
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

// evalCEL reports whether the expression matched. An error means it could not
// be decided: a missing key, a type mismatch, the cost limit.
func evalCEL(prg cel.Program, req Request) (bool, error) {
	out, _, err := prg.Eval(celInput(req))
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("evaluated to %T, not bool", out.Value())
	}
	return b, nil
}
