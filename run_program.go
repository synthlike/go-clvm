package clvm

import (
	"math"
	"time"
)

const (
	quoteCost    Cost = 20
	applyCost    Cost = 90
	guardCost    Cost = 140
	newGuardCost Cost = 500
	opCost       Cost = 1

	// stackSizeLimit is the maximum number of entries on the value and
	// environment stacks.
	stackSizeLimit = 20_000_000

	// timeoutCheckInterval is how often (in cost units) the wall clock is
	// consulted when a timeout is set.
	timeoutCheckInterval Cost = 1_000_000

	maxSoftforkDepth = 20
)

type operation uint8

const (
	opApply operation = iota
	opCons
	opExitGuard
	opSwapEval
)

// softforkGuard is the state saved when entering a softfork guard.
type softforkGuard struct {
	// expectedCost is the total program cost at which the guard must exit
	expectedCost   Cost
	allocatorState Checkpoint
	operatorSet    OperatorSet
}

// The interpreter is an explicit stack machine, so deeply nested programs
// cannot overflow the Go stack. It keeps a value stack, an operation stack
// and an environment stack, plus a stack of active softfork guards.
type runContext struct {
	a             *Allocator
	dialect       Dialect
	valStack      []NodePtr
	envStack      []NodePtr
	opStack       []operation
	softforkStack []softforkGuard
}

func (c *runContext) pop() (NodePtr, error) {
	n := len(c.valStack)
	if n == 0 {
		return Nil, errInternal(Nil, "value stack empty")
	}
	v := c.valStack[n-1]
	c.valStack = c.valStack[:n-1]
	return v, nil
}

func (c *runContext) push(n NodePtr) error {
	if len(c.valStack) == stackSizeLimit {
		return errNode(KindValueStackLimitReached, n)
	}
	c.valStack = append(c.valStack, n)
	return nil
}

func (c *runContext) pushEnv(env NodePtr) error {
	if len(c.envStack) == stackSizeLimit {
		return errNode(KindEnvironmentStackLimitReached, env)
	}
	c.envStack = append(c.envStack, env)
	return nil
}

func (c *runContext) consOp() (Cost, error) {
	v1, err := c.pop()
	if err != nil {
		return 0, err
	}
	v2, err := c.pop()
	if err != nil {
		return 0, err
	}
	p, err := c.a.NewPair(v1, v2)
	if err != nil {
		return 0, err
	}
	return 0, c.push(p)
}

// evalOpAtom schedules evaluation of (op . operands) where op is an atom:
// every operand is evaluated in env, the results are consed into a list, and
// then the operator is applied.
func (c *runContext) evalOpAtom(operator, operands, env NodePtr) (Cost, error) {
	if v, ok := c.a.SmallNumber(operator); ok && v == c.dialect.QuoteKw() {
		return quoteCost, c.push(operands)
	}
	if err := c.pushEnv(env); err != nil {
		return 0, err
	}
	c.opStack = append(c.opStack, opApply)
	if err := c.push(operator); err != nil {
		return 0, err
	}
	ops := operands
	for {
		f, r, ok := c.a.Pair(ops)
		if !ok {
			break
		}
		// each SwapEval evaluates one operand; the following Cons prepends
		// it to the result list on top of the value stack
		c.opStack = append(c.opStack, opSwapEval)
		if err := c.push(f); err != nil {
			return 0, err
		}
		ops = r
	}
	if c.a.AtomLen(ops) != 0 {
		return 0, errNode(KindInvalidNilTerminator, operands)
	}
	return opCost, c.push(Nil)
}

func (c *runContext) evalPair(program, env NodePtr) (Cost, error) {
	opNode, opList, ok := c.a.Pair(program)
	if !ok {
		// an atom program is a path into the environment
		var r Reduction
		var err error
		if program.Type() == SmallAtom {
			r, err = traversePathFast(c.a, program.index(), env)
		} else {
			r, err = traversePath(c.a, c.a.Atom(program), env)
		}
		if err != nil {
			return 0, err
		}
		return r.Cost, c.push(r.Node)
	}
	if newOperator, _, ok := c.a.Pair(opNode); ok {
		// ((X) args...) applies the lone atom X to the unevaluated args
		var inner [1]NodePtr
		if err := getArgs(c.a, opNode, inner[:], "in the ((X)...) syntax, the inner list"); err != nil {
			return 0, err
		}
		if inner[0].IsPair() {
			return 0, errOpArg(program, "in ((X)...) syntax X must be lone atom")
		}
		if err := c.pushEnv(env); err != nil {
			return 0, err
		}
		if err := c.push(newOperator); err != nil {
			return 0, err
		}
		if err := c.push(opList); err != nil {
			return 0, err
		}
		c.opStack = append(c.opStack, opApply)
		return applyCost, nil
	}
	return c.evalOpAtom(opNode, opList, env)
}

func (c *runContext) swapEvalOp() (Cost, error) {
	v2, err := c.pop()
	if err != nil {
		return 0, err
	}
	program, err := c.pop()
	if err != nil {
		return 0, err
	}
	if len(c.envStack) == 0 {
		return 0, errInternal(program, "environment stack empty")
	}
	env := c.envStack[len(c.envStack)-1]
	if err := c.push(v2); err != nil {
		return 0, err
	}
	c.opStack = append(c.opStack, opCons)
	return c.evalPair(program, env)
}

func (c *runContext) parseSoftforkArguments(args NodePtr) (OperatorSet, NodePtr, NodePtr, error) {
	var sf [4]NodePtr
	if err := getArgs(c.a, args, sf[:], "softfork"); err != nil {
		return 0, Nil, Nil, err
	}
	ext, err := uintAtom(c.a, sf[1], 4, "softfork", c.dialect.Flags())
	if err != nil {
		return 0, Nil, Nil, err
	}
	set := c.dialect.SoftforkExtension(uint32(ext))
	if set == OperatorSetDefault {
		return 0, Nil, Nil, ErrUnknownSoftforkExt
	}
	return set, sf[2], sf[3], nil
}

func (c *runContext) applyOp(currentCost, maxCost Cost) (Cost, error) {
	operandList, err := c.pop()
	if err != nil {
		return 0, err
	}
	operator, err := c.pop()
	if err != nil {
		return 0, err
	}
	if len(c.envStack) == 0 {
		return 0, errInternal(operator, "environment stack empty")
	}
	c.envStack = c.envStack[:len(c.envStack)-1]

	opAtom, isSmall := c.a.SmallNumber(operator)
	switch {
	case isSmall && opAtom == c.dialect.ApplyKw():
		var args [2]NodePtr
		if err := getArgs(c.a, operandList, args[:], "apply"); err != nil {
			return 0, err
		}
		cost, err := c.evalPair(args[0], args[1])
		return cost + applyCost, err

	case isSmall && opAtom == c.dialect.SoftforkKw():
		f, err := first(c.a, operandList)
		if err != nil {
			return 0, err
		}
		expectedCost, err := uintAtom(c.a, f, 8, "softfork", c.dialect.Flags())
		if err != nil {
			return 0, err
		}
		if expectedCost > maxCost || expectedCost == 0 {
			return 0, ErrCostExceeded
		}
		ext, prg, env, err := c.parseSoftforkArguments(operandList)
		if err != nil {
			if c.dialect.AllowUnknownOps() {
				// consensus mode: a softfork we don't understand is a no-op
				// that costs what it declares
				return expectedCost, c.push(Nil)
			}
			return 0, err
		}
		if c.dialect.Flags().Has(LimitSoftfork) && len(c.softforkStack) >= maxSoftforkDepth {
			return 0, ErrSoftforkStackDepth
		}
		if ext == OperatorSetPreHardFork {
			// grandfathered extensions ignore their declared cost
			if n := len(c.softforkStack); n > 0 {
				expectedCost = c.softforkStack[n-1].expectedCost
			} else {
				expectedCost = currentCost + maxCost
			}
		} else {
			expectedCost = currentCost + expectedCost
		}
		c.softforkStack = append(c.softforkStack, softforkGuard{
			expectedCost:   expectedCost,
			allocatorState: c.a.Checkpoint(),
			operatorSet:    ext,
		})
		c.opStack = append(c.opStack, opExitGuard)
		gc := guardCost
		if c.dialect.Flags().Has(NewCostModel) {
			gc = newGuardCost
		}
		cost, err := c.evalPair(prg, env)
		return cost + gc, err

	default:
		ext := OperatorSetDefault
		if n := len(c.softforkStack); n > 0 {
			ext = c.softforkStack[n-1].operatorSet
		}
		r, err := c.dialect.Op(c.a, operator, operandList, maxCost, ext)
		if err != nil {
			return 0, err
		}
		return r.Cost, c.push(r.Node)
	}
}

// exitGuard validates the declared cost of the softfork program, frees
// everything it allocated, and replaces its result with nil.
func (c *runContext) exitGuard(currentCost Cost) (Cost, error) {
	n := len(c.softforkStack)
	if n == 0 {
		return 0, errInternal(Nil, "exiting a softfork guard that was never entered")
	}
	guard := c.softforkStack[n-1]
	c.softforkStack = c.softforkStack[:n-1]
	if guard.operatorSet != OperatorSetPreHardFork && currentCost != guard.expectedCost {
		return 0, ErrSoftforkCostMismatch
	}
	if c.dialect.Flags().Has(SoftforkAccounting) {
		c.a.RestoreTransparentCheckpoint(&guard.allocatorState.inner)
	} else {
		c.a.RestoreCheckpoint(&guard.allocatorState)
	}
	if _, err := c.pop(); err != nil {
		return 0, err
	}
	return 0, c.push(Nil)
}

func (c *runContext) run(program, env NodePtr, maxCost Cost, timeout time.Duration) (Reduction, error) {
	defer c.a.clearValidationCaches()
	// maxCost is always in effect; it also prevents the cost from wrapping
	if maxCost == 0 {
		maxCost = math.MaxUint64
	}
	// older versions allocated an atom for the max cost; keep the atom count
	// compatible
	if err := c.a.AddGhostAtom(1); err != nil {
		return Reduction{}, err
	}
	var start time.Time
	nextTimeoutCheck := timeoutCheckInterval
	if timeout > 0 {
		start = time.Now()
	}

	cost, err := c.evalPair(program, env)
	if err != nil {
		return Reduction{Cost: cost}, err
	}
	for {
		// inside a softfork guard, its expected cost is the effective limit
		// (it never exceeds maxCost)
		effectiveMax := maxCost
		if n := len(c.softforkStack); n > 0 {
			effectiveMax = c.softforkStack[n-1].expectedCost
		}
		if cost > effectiveMax {
			return Reduction{Cost: cost}, ErrCostExceeded
		}
		if timeout > 0 && cost >= nextTimeoutCheck {
			if time.Since(start) > timeout {
				return Reduction{Cost: cost}, ErrTimeout
			}
			nextTimeoutCheck = cost + timeoutCheckInterval
		}
		n := len(c.opStack)
		if n == 0 {
			break
		}
		op := c.opStack[n-1]
		c.opStack = c.opStack[:n-1]
		var delta Cost
		switch op {
		case opApply:
			delta, err = c.applyOp(cost, effectiveMax-cost)
		case opExitGuard:
			delta, err = c.exitGuard(cost)
		case opCons:
			delta, err = c.consOp()
		case opSwapEval:
			delta, err = c.swapEvalOp()
		}
		if err != nil {
			return Reduction{Cost: cost}, err
		}
		cost += delta
	}
	result, err := c.pop()
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{cost, result}, nil
}

// RunProgram evaluates program with env as its environment (argument tree),
// failing with ErrCostExceeded if the cost would exceed maxCost. A maxCost of
// 0 means unlimited.
//
// When it fails, the Reduction's Cost is the cost accumulated up to the
// failure (excluding an operator that returned an error itself, and including
// an operation whose cost pushed the total over maxCost), with Node unset.
// clvm_rs reports no cost for a failure; this is for tools that profile
// programs that raise.
func RunProgram(a *Allocator, dialect Dialect, program, env NodePtr, maxCost Cost) (Reduction, error) {
	c := &runContext{a: a, dialect: dialect}
	return c.run(program, env, maxCost, 0)
}

// RunProgramWithTimeout is RunProgram with a wall-clock limit, checked
// roughly every 1,000,000 cost units. It fails with ErrTimeout when exceeded.
func RunProgramWithTimeout(a *Allocator, dialect Dialect, program, env NodePtr, maxCost Cost, timeout time.Duration) (Reduction, error) {
	c := &runContext{a: a, dialect: dialect}
	return c.run(program, env, maxCost, timeout)
}
