package clvm

// OpFunc is the signature shared by all operators: the allocator, the
// evaluated argument list, the remaining cost budget, and the dialect flags.
type OpFunc func(a *Allocator, args NodePtr, maxCost Cost, flags Flags) (Reduction, error)

const (
	firstCost     Cost = 30
	ifCost        Cost = 33
	newIfCost     Cost = 330
	consCost      Cost = 50
	restCost      Cost = 30
	listpCost     Cost = 19
	newListpCost  Cost = 200
	eqBaseCost    Cost = 117
	eqCostPerByte Cost = 1
)

// OpIf implements (i cond then else).
func OpIf(a *Allocator, input NodePtr, _ Cost, flags Flags) (Reduction, error) {
	var args [3]NodePtr
	if err := getArgs(a, input, args[:], "i"); err != nil {
		return Reduction{}, err
	}
	chosen := args[1]
	if nilp(a, args[0]) {
		chosen = args[2]
	}
	cost := ifCost
	if flags.Has(NewCostModel) {
		cost = newIfCost
	}
	return Reduction{cost, chosen}, nil
}

// OpCons implements (c first rest).
func OpCons(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], "c"); err != nil {
		return Reduction{}, err
	}
	p, err := a.NewPair(args[0], args[1])
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{consCost, p}, nil
}

// OpFirst implements (f pair).
func OpFirst(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "f"); err != nil {
		return Reduction{}, err
	}
	f, err := first(a, args[0])
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{firstCost, f}, nil
}

// OpRest implements (r pair).
func OpRest(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "r"); err != nil {
		return Reduction{}, err
	}
	r, err := rest(a, args[0])
	if err != nil {
		return Reduction{}, err
	}
	return Reduction{restCost, r}, nil
}

// OpListp implements (l x): 1 if x is a pair, nil otherwise.
func OpListp(a *Allocator, input NodePtr, _ Cost, flags Flags) (Reduction, error) {
	var args [1]NodePtr
	if err := getArgs(a, input, args[:], "l"); err != nil {
		return Reduction{}, err
	}
	cost := listpCost
	if flags.Has(NewCostModel) {
		cost = newListpCost
	}
	if args[0].IsPair() {
		return Reduction{cost, a.One()}, nil
	}
	return Reduction{cost, Nil}, nil
}

// OpRaise implements (x ...). A single atom argument is raised as-is;
// anything else raises the whole argument list.
func OpRaise(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	throw := input
	var args [1]NodePtr
	if matchArgs(a, input, args[:]) && args[0].IsAtom() {
		throw = args[0]
	}
	return Reduction{}, errNode(KindRaise, throw)
}

// OpEq implements (= a b) on atoms.
func OpEq(a *Allocator, input NodePtr, _ Cost, _ Flags) (Reduction, error) {
	var args [2]NodePtr
	if err := getArgs(a, input, args[:], "="); err != nil {
		return Reduction{}, err
	}
	for _, n := range args {
		if n.IsPair() {
			return Reduction{}, errOpArg(n, "= used on list")
		}
	}
	cost := eqBaseCost + Cost(a.AtomLen(args[0])+a.AtomLen(args[1]))*eqCostPerByte
	if a.AtomEq(args[0], args[1]) {
		return Reduction{cost, a.One()}, nil
	}
	return Reduction{cost, Nil}, nil
}
