// Package linkg16 implements LinkG16 (zk-creds, Appendix C) and EqWire
// (Appendix D) for gnark's native BLS12-381 Groth16 proof system.
//
// The first t circuit public inputs (after the implicit constant-one wire)
// are hidden and proven equal across all linked proofs.
package linkg16

import (
	"errors"
	"fmt"
	"math/big"

	bls381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	groth16 "github.com/consensys/gnark/backend/groth16/bls12-381"
)

// LinkG16 groups the LinkG16 proving and verification methods.
// It has no mutable state.
type LinkG16 struct{}

// LinkedGroth16 is one rerandomized and blinded Groth16 proof, together
// with its commitment U to the shared public inputs.
type LinkedGroth16 struct {
	A, C, U bls381.G1Affine
	B       bls381.G2Affine
}

// Proof is a LinkG16 proof over k underlying Groth16 proofs.
type Proof struct {
	Instances []LinkedGroth16
	EqWire    EqWireProof
}

// Prove rerandomizes existing Groth16 proofs and links their first t public
// inputs while keeping those inputs hidden from the verifier.
//
// shared is the common prefix of every circuit's public inputs; known[i]
// contains the remaining public inputs of circuit i in gnark witness order.
// The verifying keys must come from a gamma=1 setup, and native gnark
// commitments are not supported.
func (LinkG16) Prove(shared []fr.Element, proofs []*groth16.Proof, keys []*groth16.VerifyingKey, known [][]fr.Element) (*Proof, error) {
	k, t := len(proofs), len(shared)
	if k < 2 || t == 0 || len(keys) != k || len(known) != k {
		return nil, errors.New("invalid numbers of proofs, keys or shared inputs")
	}
	if err := validateKeys(keys, known, t); err != nil {
		return nil, err
	}

	out := &Proof{Instances: make([]LinkedGroth16, k)}
	blinds := make([]fr.Element, k)

	for i, original := range proofs {
		vk := keys[i]
		if original == nil || len(original.Commitments) != 0 ||
			!original.Ar.IsInSubGroup() || !original.Bs.IsInSubGroup() ||
			!original.Krs.IsInSubGroup() || original.Ar.IsInfinity() ||
			original.Bs.IsInfinity() {
			return nil, fmt.Errorf("invalid Groth16 proof %d", i)
		}

		var zeta, omega fr.Element
		for {
			if _, err := zeta.SetRandom(); err != nil {
				return nil, err
			}
			if !zeta.IsZero() {
				break
			}
		}
		if _, err := omega.SetRandom(); err != nil {
			return nil, err
		}
		if _, err := blinds[i].SetRandom(); err != nil {
			return nil, err
		}

		// Groth16.Rerand:
		// (zeta^-1 A, zeta * (B + omega * delta2), C + omega * A).
		var scalar big.Int
		var inv fr.Element
		inv.Inverse(&zeta).BigInt(&scalar)
		out.Instances[i].A.ScalarMultiplication(&original.Ar, &scalar)

		omega.BigInt(&scalar)
		var bTerm bls381.G2Affine
		bTerm.ScalarMultiplication(&vk.G2.Delta, &scalar)
		bTerm.Add(&bTerm, &original.Bs)
		zeta.BigInt(&scalar)
		out.Instances[i].B.ScalarMultiplication(&bTerm, &scalar)

		omega.BigInt(&scalar)
		var aTerm bls381.G1Affine
		aTerm.ScalarMultiplication(&original.Ar, &scalar)
		out.Instances[i].C.Add(&original.Krs, &aTerm)

		// Blind the rerandomized C as C' = C - blind * G1.
		blinds[i].BigInt(&scalar)
		aTerm.ScalarMultiplicationBase(&scalar)
		out.Instances[i].C.Sub(&out.Instances[i].C, &aTerm)
	}

	// EqWire generates U_i, proves equality of the hidden shared inputs,
	// and binds its Fiat-Shamir challenge to the linked Groth16 transcript.
	if err := (EqWire{}).Prove(out, shared, blinds, keys, known); err != nil {
		return nil, err
	}
	return out, nil
}

// Verify checks the EqWire proof and all LinkG16 pairing equations.
// known[i] excludes the hidden shared inputs and the implicit constant 1.
func (LinkG16) Verify(p *Proof, keys []*groth16.VerifyingKey, known [][]fr.Element) error {
	if p == nil {
		return errors.New("nil LinkG16 proof")
	}
	k, t := len(p.Instances), len(p.EqWire.Rho)
	if k < 2 || t == 0 || len(keys) != k || len(known) != k {
		return errors.New("invalid LinkG16 proof dimensions")
	}
	if err := validateKeys(keys, known, t); err != nil {
		return err
	}

	for i := range p.Instances {
		q := &p.Instances[i]
		if !q.A.IsInSubGroup() || !q.B.IsInSubGroup() ||
			!q.C.IsInSubGroup() || q.A.IsInfinity() || q.B.IsInfinity() {
			return fmt.Errorf("invalid Groth16 group point in instance %d", i)
		}
	}
	if err := (EqWire{}).Verify(p, keys, known); err != nil {
		return err
	}

	_, _, _, g2 := bls381.Generators()
	for i := range p.Instances {
		q, vk := &p.Instances[i], keys[i]

		// S_i = W_i0 (the implicit 1 wire) + sum_j known_ij * W_i(t+j).
		var s bls381.G1Jac
		s.FromAffine(&vk.G1.K[0])
		for j := range known[i] {
			var term bls381.G1Affine
			var scalar big.Int
			known[i][j].BigInt(&scalar)
			term.ScalarMultiplication(&vk.G1.K[1+t+j], &scalar)
			s.AddMixed(&term)
		}
		var sAffine bls381.G1Affine
		sAffine.FromJacobian(&s)
		sAffine.Add(&sAffine, &q.U)

		var minusAlpha, minusC, minusS bls381.G1Affine
		minusAlpha.Neg(&vk.G1.Alpha)
		minusC.Neg(&q.C)
		minusS.Neg(&sAffine)

		ok, err := bls381.PairingCheck(
			[]bls381.G1Affine{q.A, minusAlpha, minusC, minusS},
			[]bls381.G2Affine{q.B, vk.G2.Beta, vk.G2.Delta, g2},
		)
		if err != nil || !ok {
			return fmt.Errorf("Groth16 pairing verification failed at instance %d", i)
		}
	}
	return nil
}

func validateKeys(keys []*groth16.VerifyingKey, known [][]fr.Element, t int) error {
	_, _, _, generator := bls381.Generators()
	for i, vk := range keys {
		if vk == nil || len(vk.CommitmentKeys) != 0 ||
			len(vk.G1.K) != 1+t+len(known[i]) ||
			!vk.G2.Gamma.Equal(&generator) ||
			vk.G1.Delta.IsInfinity() || vk.G2.Delta.IsInfinity() ||
			!vk.G1.Alpha.IsInSubGroup() || !vk.G1.Delta.IsInSubGroup() ||
			!vk.G2.Beta.IsInSubGroup() || !vk.G2.Delta.IsInSubGroup() {
			return fmt.Errorf("invalid or non-LinkG16 verifying key %d", i)
		}
		for j := range vk.G1.K {
			if !vk.G1.K[j].IsInSubGroup() {
				return fmt.Errorf("invalid public wire in verifying key %d", i)
			}
		}
	}
	return nil
}
