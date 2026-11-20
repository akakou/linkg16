package linkg16

import (
	"crypto/rand"

	"github.com/consensys/gnark-crypto/ecc"
	bls "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
)

// Setup produces a Groth16 CRS with gamma = 1, as required by LinkG16.
// It is a single-party trusted setup: the caller must trust this execution.
// For production, use an independently verified multi-party MPC ceremony
// instead of this convenience wrapper.
func Setup(r1cs *cs.R1CS) (*bls.ProvingKey, *bls.VerifyingKey, error) {
	var beacon1, beacon2 [32]byte
	if _, err := rand.Read(beacon1[:]); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(beacon2[:]); err != nil {
		return nil, nil, err
	}

	n := ecc.NextPowerOfTwo(uint64(r1cs.GetNbConstraints()))
	if n < 2 {
		n = 2
	}
	p1 := mpcsetup.NewPhase1(n)
	p1.Contribute()
	commons := p1.Seal(beacon1[:])

	var p2 mpcsetup.Phase2
	evaluations := p2.Initialize(r1cs, &commons)
	p2.Contribute()
	pk, vk := p2.Seal(&commons, &evaluations, beacon2[:])
	return pk.(*bls.ProvingKey), vk.(*bls.VerifyingKey), nil
}
