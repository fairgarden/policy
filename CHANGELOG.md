# Changelog

## 0.1.0-alpha.5

- A bundle of any size loads. Before, one whose rules had more than about 260 KB to say could not be loaded by a service, as an organization's with a parent's beneath it has. `fg-policy build` now opens what it built, and fails where no service could ([#17](https://github.com/fairgarden/policy/pull/17))
- Smaller bundles for a service to run: `fg-policy build --minify` writes one without what is only for people to read, and `--split` one for each namespace's decisions, as `membership.fairgarden.org`, both in Brotli. A service given one namespace's is refused any other decision, rather than answered by its built-in rule. The whole bundle stays beside it, for any opa to read ([#18](https://github.com/fairgarden/policy/pull/18))
- What a policy says is read only when somebody asks to see it, or to keep a revision not kept yet, so a service's first decision no longer waits for it. `bundle()` gives the whole bundle, to share ([#18](https://github.com/fairgarden/policy/pull/18))

## 0.1.0-alpha.4

- One distribution can serve several organizations: `metadata.tenants` in `.manifest` says whose each root is, a standard answers with the documents of the `tenant` in its input beside everything the parents say, and `fg-policy test` runs the parents' tests again as each tenant ([#15](https://github.com/fairgarden/policy/pull/15))

## 0.1.0-alpha.3

- `fg-policy lint` checks a layer's Rego in opa's strict mode, with Regal and with markdownlint, reading the repository's own `.regal/config.yaml` and `.markdownlint.jsonc`. The build writes each standard a decision answers, refuses a layer that writes into a parent's package, and runs a parent's tests again with the organization on top. WebAssembly decisions get `time.now_ns` and `time.date`, and the Regal rule `decision-described` ships in `regal/` ([#13](https://github.com/fairgarden/policy/pull/13))

## 0.1.0-alpha.2

- Building a policy no longer walks a layer's installed packages, and reads each folder once, however many links lead to it. A docs site linked to the design system it documents led round a loop until it ran out of memory ([#11](https://github.com/fairgarden/policy/pull/11))

## 0.1.0-alpha.1

## 0.1.0-alpha.0

- Update dependencies ([#3](https://github.com/fairgarden/policy/pull/3))
- Don't install a second workspace before `pnpm run` inside a distribution ([#4](https://github.com/fairgarden/policy/pull/4))
- Commit a deduped `pnpm-lock.yaml`, so CI and releases install exactly what was resolved ([#5](https://github.com/fairgarden/policy/pull/5))
- Build the docs on `@fairgarden/design` 0.1.0-alpha.4 ([#6](https://github.com/fairgarden/policy/pull/6))
