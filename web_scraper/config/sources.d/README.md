# One file per starting point

`config/sources.toml` reads every `*.toml` here (`include = "sources.d/*.toml"`), in
file-name order. Each file holds the `[[sources]]` blocks of one starting point: its
Stage A collector and, if it has one, its hand-checked notes file.

* A block here replaces the block with the same `key` in `config/sources.toml`
  (the disabled placeholders such as `hhs_ocr`).
* The same `key` in two files here stops the run with an error.
* Set `enabled = false` to pause a starting point without deleting anything.

How to add one: `docs/adding_a_source.md`.
