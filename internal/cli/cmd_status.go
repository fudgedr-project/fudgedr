package cli

import (
	"context"
	"fmt"

	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/flow/doctor"
	"github.com/fudgedr-project/fudgedr/internal/flow/operator"
)

func runDoctor(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	if err := parseUsageFlags(args, flagSetFor("doctor")); err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntime(ctx, globals)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	result, err := doctor.RunDoctor(ctx, rt)
	if err != nil {
		return 1, result, err
	}
	if !result.OK {
		return 1, result, fmt.Errorf("doctor found failures")
	}
	return 0, result, nil
}

func runVerify(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	return runSimpleOperator(ctx, "verify", args, globals, func(rt *core.Runtime) (any, error) {
		return operator.RunVerifyOperator(ctx, rt)
	})
}

func runStatus(ctx context.Context, args []string, globals globalOptions) (int, any, error) {
	if err := parseUsageFlags(args, flagSetFor("status")); err != nil {
		return 2, nil, err
	}
	rt, err := loadRuntime(ctx, globals)
	if err != nil {
		return runtimeLoadErrorCode(err), nil, err
	}
	result, err := operator.StatusOperator(ctx, rt)
	if err != nil {
		return 1, result, err
	}
	return 0, result, nil
}
