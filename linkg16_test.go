package linkg16

import (
	"strings"
	"testing"

	bls381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	groth16 "github.com/consensys/gnark/backend/groth16/bls12-381"
)

// TestLinkG16ProveVerifyRoundTrip covers two hidden public inputs, differing
// known-input lengths, and three linked proofs. Every original proof in the
// fixture satisfies the Groth16 pairing equation for the fixture's gamma=1 VK.
func TestLinkG16ProveVerifyRoundTrip(t *testing.T) {
	f := newTestFixture(3)
	linker := LinkG16{}

	first, err := linker.Prove(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if got, want := len(first.Instances), 3; got != want {
		t.Fatalf("instance count: got %d, want %d", got, want)
	}
	if got, want := len(first.EqWire.Rho), len(f.shared); got != want {
		t.Fatalf("hidden input count: got %d, want %d", got, want)
	}
	if err := linker.Verify(first, f.keys, f.known); err != nil {
		t.Fatalf("Verify of freshly linked proof: %v", err)
	}

	// Proving twice must produce independently randomized linked instances.
	second, err := linker.Prove(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatalf("second Prove: %v", err)
	}
	if err := linker.Verify(second, f.keys, f.known); err != nil {
		t.Fatalf("Verify of second proof: %v", err)
	}
	if first.Instances[0].A.Equal(&second.Instances[0].A) &&
		first.Instances[0].B.Equal(&second.Instances[0].B) &&
		first.Instances[0].C.Equal(&second.Instances[0].C) {
		t.Fatal("two independently generated proofs have identical blinded instance 0")
	}
}

func TestLinkG16RejectsTamperedPublicInputs(t *testing.T) {
	f := newTestFixture(2)
	p, err := (LinkG16{}).Prove(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatal(err)
	}

	known := copyTestKnown(f.known)
	incrementTestFr(&known[0][0])
	if err := (LinkG16{}).Verify(p, f.keys, known); err == nil {
		t.Fatal("Verify accepted a changed known public input")
	}
}

func TestLinkG16RejectsIncorrectSharedInputs(t *testing.T) {
	f := newTestFixture(2)
	wrongShared := append([]fr.Element(nil), f.shared...)
	incrementTestFr(&wrongShared[0])

	// Prove links the supplied shared inputs. It does not first verify the
	// underlying Groth16 proofs, so the mismatch is caught at Verify time.
	p, err := (LinkG16{}).Prove(wrongShared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if err := (LinkG16{}).Verify(p, f.keys, f.known); err == nil ||
		!strings.Contains(err.Error(), "Groth16 pairing verification failed") {
		t.Fatalf("want Groth16 pairing failure for incorrect shared input, got %v", err)
	}
}

func TestLinkG16RejectsInvalidUnderlyingGroth16Proof(t *testing.T) {
	f := newTestFixture(2)
	proofs := append([]*groth16.Proof(nil), f.proofs...)
	bad := *proofs[0]
	bad.Krs = testG1(testFr(999)) // valid curve point, invalid pairing relation
	proofs[0] = &bad

	p, err := (LinkG16{}).Prove(f.shared, proofs, f.keys, f.known)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if err := (LinkG16{}).Verify(p, f.keys, f.known); err == nil ||
		!strings.Contains(err.Error(), "Groth16 pairing verification failed") {
		t.Fatalf("want Groth16 pairing failure for forged proof, got %v", err)
	}
}

func TestLinkG16RejectsMalformedProofs(t *testing.T) {
	f := newTestFixture(2)
	valid, err := (LinkG16{}).Prove(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatal(err)
	}

	if err := (LinkG16{}).Verify(nil, f.keys, f.known); err == nil {
		t.Fatal("Verify accepted a nil LinkG16 proof")
	}

	t.Run("missing EqWire response", func(t *testing.T) {
		bad := copyTestLinkedProof(valid)
		bad.EqWire.Rho = nil
		if err := (LinkG16{}).Verify(bad, f.keys, f.known); err == nil {
			t.Fatal("Verify accepted a proof without EqWire responses")
		}
	})
	t.Run("wrong instance count", func(t *testing.T) {
		bad := copyTestLinkedProof(valid)
		bad.Instances = bad.Instances[:1]
		if err := (LinkG16{}).Verify(bad, f.keys, f.known); err == nil {
			t.Fatal("Verify accepted a single linked instance")
		}
	})
	t.Run("A is infinity", func(t *testing.T) {
		bad := copyTestLinkedProof(valid)
		bad.Instances[0].A = bls381.G1Affine{}
		if err := (LinkG16{}).Verify(bad, f.keys, f.known); err == nil {
			t.Fatal("Verify accepted an invalid A point")
		}
	})
	t.Run("B is infinity", func(t *testing.T) {
		bad := copyTestLinkedProof(valid)
		bad.Instances[0].B = bls381.G2Affine{}
		if err := (LinkG16{}).Verify(bad, f.keys, f.known); err == nil {
			t.Fatal("Verify accepted an invalid B point")
		}
	})
}

func TestLinkG16ProveRejectsInvalidInputs(t *testing.T) {
	f := newTestFixture(2)
	linker := LinkG16{}

	tests := []struct {
		name   string
		shared []fr.Element
		proofs []*groth16.Proof
		keys   []*groth16.VerifyingKey
		known  [][]fr.Element
	}{
		{"no hidden wires", nil, f.proofs, f.keys, f.known},
		{"one proof", f.shared, f.proofs[:1], f.keys[:1], f.known[:1]},
		{"missing key", f.shared, f.proofs, f.keys[:1], f.known},
		{"missing known inputs", f.shared, f.proofs, f.keys, f.known[:1]},
		{"nil original proof", f.shared, []*groth16.Proof{nil, f.proofs[1]}, f.keys, f.known},
		{"nil verifying key", f.shared, f.proofs, []*groth16.VerifyingKey{nil, f.keys[1]}, f.known},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := linker.Prove(tt.shared, tt.proofs, tt.keys, tt.known); err == nil {
				t.Fatal("Prove accepted malformed inputs")
			}
		})
	}

	t.Run("non-unit gamma", func(t *testing.T) {
		keys := copyTestKeys(f.keys)
		keys[0].G2.Gamma = testG2(testFr(2))
		if _, err := linker.Prove(f.shared, f.proofs, keys, f.known); err == nil {
			t.Fatal("Prove accepted a VK without gamma=1")
		}
	})
	t.Run("wrong public wire count", func(t *testing.T) {
		keys := copyTestKeys(f.keys)
		keys[0].G1.K = keys[0].G1.K[:len(keys[0].G1.K)-1]
		if _, err := linker.Prove(f.shared, f.proofs, keys, f.known); err == nil {
			t.Fatal("Prove accepted a VK with an incorrect number of public wires")
		}
	})
	t.Run("native commitments", func(t *testing.T) {
		proofs := append([]*groth16.Proof(nil), f.proofs...)
		bad := *proofs[0]
		bad.Commitments = []bls381.G1Affine{testG1(testFr(1))}
		proofs[0] = &bad
		if _, err := linker.Prove(f.shared, proofs, f.keys, f.known); err == nil {
			t.Fatal("Prove accepted native gnark commitments")
		}
	})
}

func TestLinkG16LegacyFunctions(t *testing.T) {
	f := newTestFixture(2)
	p, err := Link(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatalf("Link: %v", err)
	}
	if err := Verify(p, f.keys, f.known); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}
