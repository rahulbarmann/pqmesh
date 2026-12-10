# Suggested commit plan

`target/` is build output. Do not add it to Git.

## 1. Initialise the Rust package

```text
chore: initialise pqmesh prototype
```

Files:

```text
pqmesh/.gitignore
pqmesh/Cargo.toml
pqmesh/Cargo.lock
pqmesh/src/lib.rs
```

## 2. Add ML-KEM support

```text
feat: add ML-KEM wrapper and roundtrip tests
```

Files:

```text
pqmesh/src/kem.rs
```

## 3. Add the radio sizing model

```text
feat: model LoRa frame airtime
```

Files:

```text
pqmesh/src/lora.rs
```

## 4. Add prototype packet framing

```text
feat: add packet fragmentation and reassembly
```

Files:

```text
pqmesh/src/wire.rs
```

## 5. Add encrypted session frames

```text
feat: add ratcheted session encryption
```

Files:

```text
pqmesh/src/session.rs
```

## 6. Add hybrid link setup

```text
feat: add hybrid post-quantum link handshakes
```

Files:

```text
pqmesh/src/handshake.rs
```

## 7. Add the network simulation

```text
feat: simulate lossy links and recorded-traffic attacks
```

Files:

```text
pqmesh/src/sim.rs
```

## 8. Add the command-line demo and benchmarks

```text
feat: add demo and benchmark commands
```

Files:

```text
pqmesh/src/main.rs
```

## 9. Document the experiment

```text
docs: document prototype scope and sample results
```

Files:

```text
pqmesh/README.md
pqmesh/RESULTS.md
pqmesh/COMMIT_PLAN.md
```
