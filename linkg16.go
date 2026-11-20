// Package linkg16 implements LinkG16 and EqWire from zk-creds (Appendices E/F)
// for gnark's native BLS12-381 Groth16 proof system.
// The first t circuit public inputs (after the implicit constant-one wire)
// are hidden and shown to be equal across all linked proofs.
package linkg16

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	bls381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	groth16 "github.com/consensys/gnark/backend/groth16/bls12-381"
)

// LinkedGroth16 is one rerandomized and blinded Groth16 proof, together
// with its commitment to the shared public inputs.
type LinkedGroth16 struct {
	A, C, U bls381.G1Affine
	B       bls381.G2Affine
}

// EqWireProof proves that every U commits to the same t field elements.
// T are the sigma-protocol commitments; Rho and Sigma are its responses.
type EqWireProof struct {
	T     []bls381.G1Affine
	Rho   []fr.Element
	Sigma []fr.Element
}

// Proof is the complete LinkG16 proof over k underlying Groth16 proofs.
type Proof struct {
	Instances []LinkedGroth16
	EqWire    EqWireProof
}

// Link rerandomizes and links existing Groth16 proofs, hiding shared.
// For each circuit, shared must be its first t public values; known[i]
// contains the remaining public values in gnark witness order.
// The keys must come from a gamma=1 setup. Native gnark commitments are
// deliberately not supported.
func Link(shared []fr.Element, proofs []*groth16.Proof, keys []*groth16.VerifyingKey, known [][]fr.Element) (*Proof, error) {
	k, t := len(proofs), len(shared)
	if k < 2 || t == 0 || len(keys) != k || len(known) != k {
		return nil, errors.New("invalid numbers of proofs, keys or shared inputs")
	}
	if err := validateKeys(keys, known, t); err != nil {
		return nil, err
	}

	out := &Proof{
		Instances: make([]LinkedGroth16, k),
		EqWire: EqWireProof{
			T:     make([]bls381.G1Affine, k),
			Rho:   make([]fr.Element, t),
			Sigma: make([]fr.Element, k),
		},
	}
	blinds := make([]fr.Element, k)
	masks := make([]fr.Element, t)
	for j := range masks {
		if _, err := masks[j].SetRandom(); err != nil {
			return nil, err
		}
	}

	for i := range proofs {
		p, vk := proofs[i], keys[i]
		if p == nil || len(p.Commitments) != 0 || !p.Ar.IsInSubGroup() ||
			!p.Bs.IsInSubGroup() || !p.Krs.IsInSubGroup() ||
			p.Ar.IsInfinity() || p.Bs.IsInfinity() {
			return nil, fmt.Errorf("invalid Groth16 proof %d", i)
		}

		var zeta, omega, mask fr.Element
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
		if _, err := mask.SetRandom(); err != nil {
			return nil, err
		}

		// Groth16.Rerand: (zeta^-1 A, zeta(B+omega delta2), C+omega A).
		var v big.Int
		var inv fr.Element
		inv.Inverse(&zeta).BigInt(&v)
		out.Instances[i].A.ScalarMultiplication(&p.Ar, &v)

		omega.BigInt(&v)
		var term2 bls381.G2Affine
		term2.ScalarMultiplication(&vk.G2.Delta, &v)
		term2.Add(&term2, &p.Bs)
		zeta.BigInt(&v)
		out.Instances[i].B.ScalarMultiplication(&term2, &v)

		omega.BigInt(&v)
		var term1 bls381.G1Affine
		term1.ScalarMultiplication(&p.Ar, &v)
		out.Instances[i].C.Add(&p.Krs, &term1)
		blinds[i].BigInt(&v)
		term1.ScalarMultiplicationBase(&v)
		out.Instances[i].C.Sub(&out.Instances[i].C, &term1)

		out.Instances[i].U = eqwireCommit(vk, shared, &blinds[i])
		out.EqWire.T[i] = eqwireCommit(vk, masks, &mask)
		out.EqWire.Sigma[i] = mask
	}

	c := challenge(out, keys, known)
	for j := range masks {
		out.EqWire.Rho[j].Mul(&c, &shared[j]).Sub(&masks[j], &out.EqWire.Rho[j])
	}
	for i := range blinds {
		var cz fr.Element
		cz.Mul(&c, &blinds[i])
		out.EqWire.Sigma[i].Sub(&out.EqWire.Sigma[i], &cz)
	}
	return out, nil
}

// Verify checks EqWire and each LinkG16 pairing equation.
// known[i] is the remaining public input vector for circuit i, *not* the
// full gnark public witness, and never includes the hidden shared values.
func Verify(p *Proof, keys []*groth16.VerifyingKey, known [][]fr.Element) error {
	if p == nil {
		return errors.New("nil LinkG16 proof")
	}
	k, t := len(p.Instances), len(p.EqWire.Rho)
	if k < 2 || t == 0 || len(keys) != k || len(known) != k ||
		len(p.EqWire.T) != k || len(p.EqWire.Sigma) != k {
		return errors.New("invalid LinkG16 proof dimensions")
	}
	if err := validateKeys(keys, known, t); err != nil {
		return err
	}

	for i := range p.Instances {
		q := &p.Instances[i]
		if !q.A.IsInSubGroup() || !q.B.IsInSubGroup() ||
			!q.C.IsInSubGroup() || !q.U.IsInSubGroup() ||
			!p.EqWire.T[i].IsInSubGroup() || q.A.IsInfinity() || q.B.IsInfinity() {
			return fmt.Errorf("invalid group point in instance %d", i)
		}
	}

	c := challenge(p, keys, known)
	var cBig big.Int
	c.BigInt(&cBig)
	for i := range p.Instances {
		q, vk := &p.Instances[i], keys[i]

		// T_i = sum_j rho_j W_ij + sigma_i delta1_i + c U_i.
		check := eqwireCommit(vk, p.EqWire.Rho, &p.EqWire.Sigma[i])
		var cU bls381.G1Affine
		cU.ScalarMultiplication(&q.U, &cBig)
		check.Add(&check, &cU)
		if !check.Equal(&p.EqWire.T[i]) {
			return fmt.Errorf("EqWire verification failed at instance %d", i)
		}
	}

	_, _, _, g2 := bls381.Generators()
	for i := range p.Instances {
		q, vk := &p.Instances[i], keys[i]
		// S_i = W_i0 (the implicit constant 1) + sum known_j W_i(t+j).
		var s bls381.G1Jac
		s.FromAffine(&vk.G1.K[0])
		for j := range known[i] {
			var tmp bls381.G1Affine
			var scalar big.Int
			known[i][j].BigInt(&scalar)
			tmp.ScalarMultiplication(&vk.G1.K[1+t+j], &scalar)
			s.AddMixed(&tmp)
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

// eqwireCommit is z[delta]_1 + sum_j a_j W_j, the EqWire relation.
func eqwireCommit(vk *groth16.VerifyingKey, a []fr.Element, z *fr.Element) bls381.G1Affine {
	var scalar big.Int
	z.BigInt(&scalar)
	var initial bls381.G1Affine
	initial.ScalarMultiplication(&vk.G1.Delta, &scalar)
	var sum bls381.G1Jac
	sum.FromAffine(&initial)
	for j := range a {
		var term bls381.G1Affine
		a[j].BigInt(&scalar)
		term.ScalarMultiplication(&vk.G1.K[1+j], &scalar)
		sum.AddMixed(&term)
	}
	var result bls381.G1Affine
	result.FromJacobian(&sum)
	return result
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

// challenge is the domain-separated Fiat-Shamir transform of EqWire, bound to
// the *ordered* verifying keys, complete public statements, blinded Groth16
// proofs, EqWire base commitments and sigma commitments.
func challenge(p *Proof, keys []*groth16.VerifyingKey, known [][]fr.Element) fr.Element {
	h := sha512.New()
	_, _ = h.Write([]byte("zk-creds/LinkG16/EqWire/BLS12-381/v1"))
	var n [8]byte
	putLen := func(x int) {
		binary.BigEndian.PutUint64(n[:], uint64(x))
		_, _ = h.Write(n[:])
	}
	putG1 := func(x *bls381.G1Affine) {
		b := x.Bytes()
		_, _ = h.Write(b[:])
	}
	putG2 := func(x *bls381.G2Affine) {
		b := x.Bytes()
		_, _ = h.Write(b[:])
	}
	putFr := func(x *fr.Element) {
		b := x.Bytes()
		_, _ = h.Write(b[:])
	}
	putLen(len(p.Instances))
	putLen(len(p.EqWire.Rho))
	for i, vk := range keys {
		putG1(&vk.G1.Alpha)
		putG1(&vk.G1.Delta)
		putG2(&vk.G2.Beta)
		putG2(&vk.G2.Delta)
		putG2(&vk.G2.Gamma)
		putLen(len(vk.G1.K))
		for j := range vk.G1.K {
			putG1(&vk.G1.K[j])
		}
		putLen(len(known[i]))
		for j := range known[i] {
			putFr(&known[i][j])
		}
		q := &p.Instances[i]
		putG1(&q.A)
		putG2(&q.B)
		putG1(&q.C)
		putG1(&q.U)
		putG1(&p.EqWire.T[i])
	}
	var c fr.Element
	c.SetBytes(h.Sum(nil))
	return c
}
