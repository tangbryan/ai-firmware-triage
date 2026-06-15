# Aegis CLI

`aegis` is the Go command-line client for **Aegis**, an AI firmware-vulnerability-triage
platform. It talks to the Aegis FastAPI service over REST and gives you health
checks, inventory browsing, and color-coded triage reports from your terminal.

## Build

```sh
go build -o aegis .
```

This produces a single self-contained `aegis` binary (the only dependency is
[Cobra](https://github.com/spf13/cobra)).

## Configuration

The base API URL is resolved in this order:

1. The `--api` flag (persistent, available on every command)
2. The `AEGIS_API_URL` environment variable
3. The default `http://localhost:8088`

```sh
export AEGIS_API_URL=http://aegis.internal:8088
# or
aegis --api http://aegis.internal:8088 health
```

Color output is automatic for terminals and is disabled when `NO_COLOR` is set
or when stdout is not a TTY.

## Commands

### `aegis health`

Check the service status and how many CVEs / inventory nodes it knows about.

```sh
aegis health
```

### `aegis inventory`

List every server node as a table (`NODE | HOSTNAME | CRITICALITY | INTERNET | #COMPONENTS`).

```sh
aegis inventory
```

### `aegis inventory <node_id>`

Show one node's details plus a table of its firmware components
(`COMPONENT | VENDOR | MODEL | VERSION`).

```sh
aegis inventory node-001
```

### `aegis scan <node_id>`

Run a fresh triage scan on a node and pretty-print the report: header,
executive summary, and findings sorted by priority with color-coded priority
labels.

```sh
aegis scan node-001
```

### `aegis triage <node_id>`

Show the most recently stored triage report for a node (same output as `scan`).
If none exists yet, you'll get a hint to run `aegis scan <node_id>` first.

```sh
aegis triage node-001
```

## Help

Every command has `--help` with usage examples:

```sh
aegis --help
aegis scan --help
```
