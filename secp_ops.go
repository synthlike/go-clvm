package clvm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

const (
	secp256r1VerifyCost Cost = 1850000
	secp256k1VerifyCost Cost = 1300000
)

// isSEC1Point reports whether b has the shape of a compressed (33 bytes,
// 0x02/0x03) or uncompressed (65 bytes, 0x04) SEC1 point. Hybrid (0x06/0x07)
// and identity encodings are rejected, as by the RustCrypto parsers.
func isSEC1Point(b []byte) bool {
	switch len(b) {
	case 33:
		return b[0] == 0x02 || b[0] == 0x03
	case 65:
		return b[0] == 0x04
	}
	return false
}

// OpSecp256k1Verify implements (secp256k1_verify pubkey digest sig). The
// signature is 64 bytes r||s with r, s in [1, n-1]; high-S signatures fail,
// matching the k256 crate.
func OpSecp256k1Verify(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	cost := secp256k1VerifyCost
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	// arguments are checked in clvm_rs order: pubkey, digest, signature
	var args [3]NodePtr
	if err := getArgs(a, input, args[:], "secp256k1_verify"); err != nil {
		return Reduction{}, err
	}
	pkb, err := atomArg(a, args[0], "secp256k1_verify pubkey")
	if err != nil {
		return Reduction{}, err
	}
	if !isSEC1Point(pkb) {
		return Reduction{}, errOpArg(input, "secp256k1_verify: pubkey is not valid")
	}
	pk, err := secp256k1.ParsePubKey(pkb)
	if err != nil {
		return Reduction{}, errOpArg(input, "secp256k1_verify: pubkey is not valid")
	}
	msg, err := atomArg(a, args[1], "secp256k1_verify msg")
	if err != nil {
		return Reduction{}, err
	}
	if len(msg) != 32 {
		return Reduction{}, errOpArg(input, "secp256k1_verify: message digest is not 32 bytes")
	}
	sigb, err := atomArg(a, args[2], "secp256k1_verify sig")
	if err != nil {
		return Reduction{}, err
	}
	var r, s secp256k1.ModNScalar
	if len(sigb) != 64 || r.SetByteSlice(sigb[:32]) || s.SetByteSlice(sigb[32:]) || r.IsZero() || s.IsZero() {
		return Reduction{}, errOpArg(input, "secp256k1_verify: signature is not valid")
	}
	if s.IsOverHalfOrder() || !k1ecdsa.NewSignature(&r, &s).Verify(msg, pk) {
		return Reduction{}, errNode(KindSecp256Failed, input)
	}
	return Reduction{cost, Nil}, nil
}

// OpSecp256r1Verify implements (secp256r1_verify pubkey digest sig) on P-256.
func OpSecp256r1Verify(a *Allocator, input NodePtr, maxCost Cost, _ Flags) (Reduction, error) {
	cost := secp256r1VerifyCost
	if err := checkCost(cost, maxCost); err != nil {
		return Reduction{}, err
	}
	var args [3]NodePtr
	if err := getArgs(a, input, args[:], "secp256r1_verify"); err != nil {
		return Reduction{}, err
	}
	pkb, err := atomArg(a, args[0], "secp256r1_verify pubkey")
	if err != nil {
		return Reduction{}, err
	}
	pk, ok := parseP256PublicKey(pkb)
	if !ok {
		return Reduction{}, errOpArg(input, "secp256r1_verify: pubkey is not valid")
	}
	msg, err := atomArg(a, args[1], "secp256r1_verify msg")
	if err != nil {
		return Reduction{}, err
	}
	if len(msg) != 32 {
		return Reduction{}, errOpArg(input, "secp256r1_verify: message digest is not 32 bytes")
	}
	sigb, err := atomArg(a, args[2], "secp256r1_verify sig")
	if err != nil {
		return Reduction{}, err
	}
	n := elliptic.P256().Params().N
	if len(sigb) != 64 {
		return Reduction{}, errOpArg(input, "secp256r1_verify: signature is not valid")
	}
	r := new(big.Int).SetBytes(sigb[:32])
	s := new(big.Int).SetBytes(sigb[32:])
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return Reduction{}, errOpArg(input, "secp256r1_verify: signature is not valid")
	}
	if !ecdsa.Verify(pk, msg, r, s) {
		return Reduction{}, errNode(KindSecp256Failed, input)
	}
	return Reduction{cost, Nil}, nil
}

func parseP256PublicKey(b []byte) (*ecdsa.PublicKey, bool) {
	if !isSEC1Point(b) {
		return nil, false
	}
	curve := elliptic.P256()
	uncompressed := b
	if len(b) == 33 {
		x, y := elliptic.UnmarshalCompressed(curve, b)
		if x == nil {
			return nil, false
		}
		uncompressed = elliptic.Marshal(curve, x, y) //nolint:staticcheck // only used to re-encode a validated point
	}
	pk, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return nil, false
	}
	return pk, true
}
