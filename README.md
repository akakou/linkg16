# linkg16

A Go implementation of **LinkG16** and **EqWire** from *zk-creds* (Appendices E/F), built on gnark's BLS12-381 Groth16 implementation.

It links two or more Groth16 proofs and proves that their first `t` public inputs are equal, without revealing those shared values.

## Usage

1. Generate compatible Groth16 keys with `Setup(r1cs)` and create the underlying proofs.
2. Pass the shared inputs, proofs, verifying keys, and remaining public inputs to `Link`.
3. Check the resulting linked proof with `Verify`.

```go
linked, err := linkg16.Link(shared, proofs, keys, known)
if err != nil {
    // Handle error.
}

err = linkg16.Verify(linked, keys, known)
```

- `shared`: the first `t` public inputs, common to every proof.
- `proofs`, `keys`: the Groth16 proofs and corresponding verifying keys (at least two).
- `known[i]`: the remaining public inputs for proof `i`, excluding `shared`, in gnark witness order.

## Tests

This archive does not include a `go.mod` file. Initialize a Go module and resolve its dependencies before running the tests:

```sh
go mod init example.com/linkg16  # Replace with your module path.
go mod tidy
go test ./...
```

## Notes

- LinkG16 requires keys generated with `gamma = 1`. Native gnark commitments are not supported.
- `Setup` is a **single-party trusted setup** convenience function. For production, use an independently verified multi-party ceremony.

## License

MIT — see [LICENSE](LICENSE).
