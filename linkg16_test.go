package linkg16

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	bls "github.com/consensys/gnark/backend/groth16/bls12-381"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type squareCircuit struct {
	Shared  frontend.Variable `gnark:",public"`
	Visible frontend.Variable `gnark:",public"`
	Secret  frontend.Variable
}

func (c *squareCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.Shared, c.Shared), api.Add(c.Visible, c.Secret))
	return nil
}

type sumCircuit struct {
	Shared  frontend.Variable `gnark:",public"`
	Visible frontend.Variable `gnark:",public"`
	Secret  frontend.Variable
}

func (c *sumCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Add(c.Shared, c.Secret), c.Visible)
	return nil
}

type twoSharedCircuit struct {
	Shared0 frontend.Variable `gnark:",public"`
	Shared1 frontend.Variable `gnark:",public"`
	Visible frontend.Variable `gnark:",public"`
	Secret  frontend.Variable
}

func (c *twoSharedCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Add(api.Mul(c.Shared0, c.Shared1), c.Secret), c.Visible)
	return nil
}

// A fixture generates real gnark proofs and distinct gamma=1 keys.
type fixture struct {
	proofs []*bls.Proof
	keys   []*bls.VerifyingKey
	shared []fr.Element
	known  [][]fr.Element
}

func makeFixture(tb testing.TB, differentSecondShared bool) fixture {
	tb.Helper()
	assignments := []frontend.Circuit{
		&squareCircuit{Shared: 3, Visible: 5, Secret: 4},
		&sumCircuit{Shared: 3, Visible: 11, Secret: 8},
	}
	if differentSecondShared {
		assignments[1] = &sumCircuit{Shared: 4, Visible: 11, Secret: 7}
	}
	circuits := []frontend.Circuit{&squareCircuit{}, &sumCircuit{}}
	f := fixture{
		proofs: make([]*bls.Proof, len(circuits)),
		keys:   make([]*bls.VerifyingKey, len(circuits)),
		shared: []fr.Element{fr.NewElement(3)},
		known:  [][]fr.Element{{fr.NewElement(5)}, {fr.NewElement(11)}},
	}
	for i := range circuits {
		compiled, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, circuits[i])
		if err != nil {
			tb.Fatal(err)
		}
		pk, vk, err := Setup(compiled.(*cs.R1CS))
		if err != nil {
			tb.Fatal(err)
		}
		witness, err := frontend.NewWitness(assignments[i], ecc.BLS12_381.ScalarField())
		if err != nil {
			tb.Fatal(err)
		}
		proof, err := groth16.Prove(compiled, pk, witness)
		if err != nil {
			tb.Fatal(err)
		}
		publicWitness, err := witness.Public()
		if err != nil {
			tb.Fatal(err)
		}
		if err := groth16.Verify(proof, vk, publicWitness); err != nil {
			tb.Fatalf("gamma=1 setup failed native Groth16 verification: %v", err)
		}
		f.proofs[i] = proof.(*bls.Proof)
		f.keys[i] = vk
	}
	return f
}

func TestLinkVerifyAndRerandomize(t *testing.T) {
	f := makeFixture(t, false)
	p, err := Link(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, f.keys, f.known); err != nil {
		t.Fatal(err)
	}
	q, err := Link(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(q, f.keys, f.known); err != nil {
		t.Fatal(err)
	}
	for i := range p.Instances {
		if p.Instances[i].A.Equal(&q.Instances[i].A) || p.Instances[i].U.Equal(&q.Instances[i].U) {
			t.Fatal("rerandomization produced a repeated group element")
		}
	}
}

func TestRejectDifferentHiddenValues(t *testing.T) {
	f := makeFixture(t, true)
	p, err := Link(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, f.keys, f.known); err == nil {
		t.Fatal("linked proofs with different hidden values")
	}
}

func TestRejectTampering(t *testing.T) {
	f := makeFixture(t, false)
	p, err := Link(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatal(err)
	}
	badKnown := [][]fr.Element{{fr.NewElement(6)}, {fr.NewElement(11)}}
	if Verify(p, f.keys, badKnown) == nil {
		t.Fatal("accepted a changed public input")
	}
	var one fr.Element
	one.SetOne()
	p.EqWire.Rho[0].Add(&p.EqWire.Rho[0], &one)
	if Verify(p, f.keys, f.known) == nil {
		t.Fatal("accepted a changed EqWire response")
	}
	p, err = Link(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		t.Fatal(err)
	}
	_, _, g1, _ := curve.Generators()
	p.Instances[0].A.Add(&p.Instances[0].A, &g1)
	if Verify(p, f.keys, f.known) == nil {
		t.Fatal("accepted a changed Groth16 proof")
	}
}

func TestRejectNonLinkableKey(t *testing.T) {
	f := makeFixture(t, false)
	keys := append([]*bls.VerifyingKey(nil), f.keys...)
	modified := *keys[0]
	modified.G2.Gamma = modified.G2.Delta
	keys[0] = &modified
	if _, err := Link(f.shared, f.proofs, keys, f.known); err == nil {
		t.Fatal("accepted key with gamma != 1")
	}
}

func TestThreeProofsTwoHiddenInputs(t *testing.T) {
	const k = 3
	proofs := make([]*bls.Proof, k)
	keys := make([]*bls.VerifyingKey, k)
	known := make([][]fr.Element, k)
	for i := range proofs {
		compiled, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &twoSharedCircuit{})
		if err != nil {
			t.Fatal(err)
		}
		pk, vk, err := Setup(compiled.(*cs.R1CS))
		if err != nil {
			t.Fatal(err)
		}
		// shared inputs (2,7), and a different public output for each proof
		visible := 15 + i
		assignment := &twoSharedCircuit{Shared0: 2, Shared1: 7, Visible: visible, Secret: visible - 14}
		w, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		proof, err := groth16.Prove(compiled, pk, w)
		if err != nil {
			t.Fatal(err)
		}
		proofs[i], keys[i], known[i] = proof.(*bls.Proof), vk, []fr.Element{fr.NewElement(uint64(visible))}
	}
	shared := []fr.Element{fr.NewElement(2), fr.NewElement(7)}
	p, err := Link(shared, proofs, keys, known)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, keys, known); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkLink(b *testing.B) {
	f := makeFixture(b, false)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Link(f.shared, f.proofs, f.keys, f.known); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	f := makeFixture(b, false)
	p, err := Link(f.shared, f.proofs, f.keys, f.known)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := Verify(p, f.keys, f.known); err != nil {
			b.Fatal(err)
		}
	}
}
