package linkg16

import (
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	groth16 "github.com/consensys/gnark/backend/groth16/bls12-381"
)

// Link preserves the original API; it is equivalent to (LinkG16{}).Prove.
func Link(shared []fr.Element, proofs []*groth16.Proof, keys []*groth16.VerifyingKey, known [][]fr.Element) (*Proof, error) {
	return (LinkG16{}).Prove(shared, proofs, keys, known)
}

// Verify preserves the original API; it is equivalent to (LinkG16{}).Verify.
func Verify(p *Proof, keys []*groth16.VerifyingKey, known [][]fr.Element) error {
	return (LinkG16{}).Verify(p, keys, known)
}
