package linkg16

import (
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	groth16 "github.com/consensys/gnark/backend/groth16/bls12-381"
)

// TestEqWireProveVerifyRoundTrip calls EqWire.Prove and EqWire.Verify
// directly, independent of LinkG16.Prove. The pre-blinded A, B, C values
// form a complete, valid pairing statement once EqWire sets U.
func TestEqWireProveVerifyRoundTrip(t *testing.T) {
	f := newTestFixture(3)
	p, blinds := newTestEqWireContext(f)
	eq := EqWire{}

	if err := eq.Prove(p, f.shared, blinds, f.keys, f.known); err != nil {
		t.Fatalf("EqWire.Prove: %v", err)
	}
	if got, want := len(p.EqWire.T), 3; got != want {
		t.Fatalf("T count: got %d, want %d", got, want)
	}
	if got, want := len(p.EqWire.Rho), len(f.shared); got != want {
		t.Fatalf("Rho count: got %d, want %d", got, want)
	}
	if got, want := len(p.EqWire.Sigma), 3; got != want {
		t.Fatalf("Sigma count: got %d, want %d", got, want)
	}
	if err := eq.Verify(p, f.keys, f.known); err != nil {
		t.Fatalf("EqWire.Verify: %v", err)
	}
	if err := (LinkG16{}).Verify(p, f.keys, f.known); err != nil {
		t.Fatalf("LinkG16.Verify of manually constructed proof: %v", err)
	}
}

func TestEqWireRejectsTampering(t *testing.T) {
	f := newTestFixture(2)
	p, blinds := newTestEqWireContext(f)
	if err := (EqWire{}).Prove(p, f.shared, blinds, f.keys, f.known); err != nil {
		t.Fatal(err)
	}

	// The Fiat-Shamir challenge commits to the complete ordered transcript:
	// A, B, C, U, EqWire T, verifying keys and known public inputs. Rho and
	// Sigma are then checked in the EqWire response equations.
	tests := []struct {
		name   string
		mutate func(*Proof, []*groth16.VerifyingKey, [][]fr.Element)
	}{
		{"A", func(q *Proof, _ []*groth16.VerifyingKey, _ [][]fr.Element) {
			q.Instances[0].A = testG1(testFr(101))
		}},
		{"B", func(q *Proof, _ []*groth16.VerifyingKey, _ [][]fr.Element) {
			q.Instances[0].B = testG2(testFr(103))
		}},
		{"C", func(q *Proof, _ []*groth16.VerifyingKey, _ [][]fr.Element) {
			q.Instances[0].C = testG1(testFr(107))
		}},
		{"U", func(q *Proof, _ []*groth16.VerifyingKey, _ [][]fr.Element) {
			q.Instances[0].U = testG1(testFr(109))
		}},
		{"T", func(q *Proof, _ []*groth16.VerifyingKey, _ [][]fr.Element) {
			q.EqWire.T[0] = testG1(testFr(113))
		}},
		{"Rho", func(q *Proof, _ []*groth16.VerifyingKey, _ [][]fr.Element) {
			incrementTestFr(&q.EqWire.Rho[0])
		}},
		{"Sigma", func(q *Proof, _ []*groth16.VerifyingKey, _ [][]fr.Element) {
			incrementTestFr(&q.EqWire.Sigma[0])
		}},
		{"known input", func(_ *Proof, _ []*groth16.VerifyingKey, known [][]fr.Element) {
			incrementTestFr(&known[0][0])
		}},
		{"verifying key", func(_ *Proof, keys []*groth16.VerifyingKey, _ [][]fr.Element) {
			keys[0].G1.K[1] = testG1(testFr(127))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changedProof := copyTestLinkedProof(p)
			changedKeys := copyTestKeys(f.keys)
			changedKnown := copyTestKnown(f.known)
			tt.mutate(changedProof, changedKeys, changedKnown)
			if err := (EqWire{}).Verify(changedProof, changedKeys, changedKnown); err == nil {
				t.Fatal("EqWire.Verify accepted a modified transcript or response")
			}
		})
	}
}

func TestEqWireDoesNotReplaceGroth16PairingCheck(t *testing.T) {
	f := newTestFixture(2)
	p, blinds := newTestEqWireContext(f)

	// EqWire binds itself to C without validating C against Groth16.
	// The EqWire proof must pass while the complete LinkG16 proof fails.
	p.Instances[0].C = testG1(testFr(211))
	if err := (EqWire{}).Prove(p, f.shared, blinds, f.keys, f.known); err != nil {
		t.Fatal(err)
	}
	if err := (EqWire{}).Verify(p, f.keys, f.known); err != nil {
		t.Fatalf("EqWire should not check Groth16 pairings: %v", err)
	}
	if err := (LinkG16{}).Verify(p, f.keys, f.known); err == nil ||
		!strings.Contains(err.Error(), "Groth16 pairing verification failed") {
		t.Fatalf("want LinkG16 pairing failure, got %v", err)
	}
}

func TestEqWireRejectsInvalidDimensions(t *testing.T) {
	f := newTestFixture(2)
	eq := EqWire{}
	p, blinds := newTestEqWireContext(f)

	if err := eq.Prove(nil, f.shared, blinds, f.keys, f.known); err == nil {
		t.Fatal("Prove accepted a nil proof")
	}
	if err := eq.Prove(p, nil, blinds, f.keys, f.known); err == nil {
		t.Fatal("Prove accepted zero shared inputs")
	}
	if err := eq.Prove(p, f.shared, blinds[:1], f.keys, f.known); err == nil {
		t.Fatal("Prove accepted too few blinding factors")
	}
	if err := eq.Prove(p, f.shared, blinds, f.keys[:1], f.known); err == nil {
		t.Fatal("Prove accepted too few verifying keys")
	}
	if err := eq.Prove(p, f.shared, blinds, f.keys, f.known[:1]); err == nil {
		t.Fatal("Prove accepted too few public input vectors")
	}

	// Start with a good EqWire proof and then remove one component at a time.
	if err := eq.Prove(p, f.shared, blinds, f.keys, f.known); err != nil {
		t.Fatal(err)
	}
	if err := eq.Verify(nil, f.keys, f.known); err == nil {
		t.Fatal("Verify accepted a nil proof")
	}

	for _, tt := range []struct {
		name   string
		mutate func(*Proof)
	}{
		{"no T", func(q *Proof) { q.EqWire.T = nil }},
		{"no Sigma", func(q *Proof) { q.EqWire.Sigma = nil }},
		{"no Rho", func(q *Proof) { q.EqWire.Rho = nil }},
		{"one instance", func(q *Proof) { q.Instances = q.Instances[:1] }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bad := copyTestLinkedProof(p)
			tt.mutate(bad)
			if err := eq.Verify(bad, f.keys, f.known); err == nil {
				t.Fatal("Verify accepted malformed EqWire proof")
			}
		})
	}
}

func TestEqWireRejectsInconsistentBlinding(t *testing.T) {
	f := newTestFixture(2)
	p, blinds := newTestEqWireContext(f)
	wrongBlinds := append([]fr.Element(nil), blinds...)
	incrementTestFr(&wrongBlinds[0])

	// EqWire faithfully proves the (shared, wrongBlinds) commitments it is
	// given; it cannot tell that C was blinded using different factors.
	if err := (EqWire{}).Prove(p, f.shared, wrongBlinds, f.keys, f.known); err != nil {
		t.Fatalf("EqWire.Prove: %v", err)
	}
	if err := (EqWire{}).Verify(p, f.keys, f.known); err != nil {
		t.Fatalf("EqWire.Verify: %v", err)
	}
	if err := (LinkG16{}).Verify(p, f.keys, f.known); err == nil {
		t.Fatal("LinkG16.Verify accepted an EqWire commitment inconsistent with the C blinding")
	}
}

func TestEqWireProveRejectsInvalidVerifyingKey(t *testing.T) {
	f := newTestFixture(2)
	p, blinds := newTestEqWireContext(f)
	keys := copyTestKeys(f.keys)
	keys[0].G2.Gamma = testG2(testFr(2))
	if err := (EqWire{}).Prove(p, f.shared, blinds, keys, f.known); err == nil {
		t.Fatal("EqWire.Prove accepted a VK without gamma=1")
	}
}

// This also checks a verifier's response to a valid-curve-but-invalid EqWire
// commitment, rather than depending on invalid-curve encodings.
func TestEqWireRejectsDifferentCommittedInputs(t *testing.T) {
	f := newTestFixture(2)
	p, blinds := newTestEqWireContext(f)
	if err := (EqWire{}).Prove(p, f.shared, blinds, f.keys, f.known); err != nil {
		t.Fatal(err)
	}

	// Replace instance 1's U with a commitment to another shared vector.
	otherShared := append([]fr.Element(nil), f.shared...)
	incrementTestFr(&otherShared[0])
	p.Instances[1].U = eqwireCommit(f.keys[1], otherShared, &blinds[1])
	if err := (EqWire{}).Verify(p, f.keys, f.known); err == nil {
		t.Fatal("EqWire.Verify accepted inconsistent hidden inputs")
	}
}
