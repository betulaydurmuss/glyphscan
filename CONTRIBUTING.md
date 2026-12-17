# Contributing

Issues and pull requests are welcome.

- Keep to the standard library; glyphscan has no dependencies and should
  stay that way.
- Run `go test -race ./...` and `golangci-lint run` before opening a pull
  request.
- New detections are the most useful contribution. A finding needs an
  entry in `internal/scan/catalog.go` that says why it matters and what to
  do, a rule in the engine, and a test in `scan_test.go` that plays the
  connections through the small lab at the top of that file.
- A fingerprint that comes out wrong is the next most useful report. JA4
  and JA3 have published reference values; paste the hello with
  `glyphscan session -id ID -format markdown`, or a small capture of the
  handshake with anything private replaced: addresses swapped for the
  documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and
  2001:db8::/32 and names for example.com ones, to keep it shareable.
- An extension, group, signature algorithm or cipher suite without a name
  belongs in the tables of `internal/hello` or `internal/fingerprint`, with
  its IANA code point.
- The demo office is built by hand in `internal/demo`; a new problem
  belongs there with an expectation in `demo_test.go`.
- The panel is plain HTML, CSS and JavaScript under `internal/server/ui`.
  The content security policy forbids inline scripts and styles, including
  `style` attributes in markup.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
