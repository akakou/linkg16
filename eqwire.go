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

// EqWire groups the EqWire proving and verification methods.
// It has no mutable state.
type EqWire struct{}

// EqWireProof proves that each U_i commits to the same hidden t field elements.
// T holds sigma-protocol commitments; Rho and Sigma hold their responses.
type EqWireProof struct {
	T     []bls381.G1Affine
	Rho   []fr.Element
	Sigma []fr.Element
}

// Prove constructs the EqWire commitment U_i and equality proof.
// p.Instances must already contain the rerandomized and blinded A, B, C
// values. The challenge includes those values as well as keys and known;
// therefore this proof is bound to its enclosing LinkG16 transcript.
// blinds[i] is the blinding factor used in instance i's C value.
func (EqWire) Prove(p *Proof, shared, blinds []fr.Element, keys []*groth16.VerifyingKey, known [][]fr.Element) error {
	if p == nil {
		return errors.New("nil LinkG16 proof")
	}
	k, t := len(p.Instances), len(shared)
	if k < 2 || t == 0 || len(blinds) != k || len(keys) != k || len(known) != k {
		return errors.New("invalid EqWire proving dimensions")
	}
	if err := validateKeys(keys, known, t); err != nil {
		return err
	}

	p.EqWire = EqWireProof{
		T:     make([]bls381.G1Affine, k),
		Rho:   make([]fr.Element, t),
		Sigma: make([]fr.Element, k),
	}
	masks := make([]fr.Element, t)
	for j := range masks {
		if _, err := masks[j].SetRandom(); err != nil {
			return err
		}
	}

	for i := range p.Instances {
		var mask fr.Element
		if _, err := mask.SetRandom(); err != nil {
			return err
		}

		p.Instances[i].U = eqwireCommit(keys[i], shared, &blinds[i])
		p.EqWire.T[i] = eqwireCommit(keys[i], masks, &mask)
		p.EqWire.Sigma[i] = mask
	}

	c := challenge(p, keys, known)
	for j := range masks {
		var cShared fr.Element
		cShared.Mul(&c, &shared[j])
		p.EqWire.Rho[j].Sub(&masks[j], &cShared)
	}
	for i := range blinds {
		var cBlind fr.Element
		cBlind.Mul(&c, &blinds[i])
		p.EqWire.Sigma[i].Sub(&p.EqWire.Sigma[i], &cBlind)
	}
	return nil
}

// Verify checks the equality of the hidden public inputs across all U_i.
// It verifies the EqWire part only, not the Groth16 pairing equations;
// callers should use (LinkG16{}).Verify for the complete LinkG16 proof.
func (EqWire) Verify(p *Proof, keys []*groth16.VerifyingKey, known [][]fr.Element) error {
	if p == nil {
		return errors.New("nil LinkG16 proof")
	}
	k, t := len(p.Instances), len(p.EqWire.Rho)
	if k < 2 || t == 0 || len(keys) != k || len(known) != k ||
		len(p.EqWire.T) != k || len(p.EqWire.Sigma) != k {
		return errors.New("invalid EqWire proof dimensions")
	}
	if err := validateKeys(keys, known, t); err != nil {
		return err
	}
	for i := range p.Instances {
		if !p.Instances[i].U.IsInSubGroup() || !p.EqWire.T[i].IsInSubGroup() {
			return fmt.Errorf("invalid EqWire group point in instance %d", i)
		}
	}

	c := challenge(p, keys, known)
	var cBig big.Int
	c.BigInt(&cBig)
	for i := range p.Instances {
		// T_i = sum_j rho_j * W_ij + sigma_i * delta1_i + c * U_i.
		check := eqwireCommit(keys[i], p.EqWire.Rho, &p.EqWire.Sigma[i])
		var cU bls381.G1Affine
		cU.ScalarMultiplication(&p.Instances[i].U, &cBig)
		check.Add(&check, &cU)
		if !check.Equal(&p.EqWire.T[i]) {
			return fmt.Errorf("EqWire verification failed at instance %d", i)
		}
	}
	return nil
}

// eqwireCommit computes z * delta1 + sum_j a_j * W_j.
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

// challenge is a domain-separated Fiat-Shamir challenge bound to the ordered
// verifying keys, known inputs, blinded Groth16 proofs, U_i, and EqWire T_i.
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
