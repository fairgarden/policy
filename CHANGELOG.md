# Changelog

## 0.1.0-alpha.9

## 0.1.0-alpha.8

- The examples in the docs, and `examples/bylaws`, are a community garden's ([#26](https://github.com/fairgarden/policy/pull/26))

## 0.1.0-alpha.7

- The id service can tell a service more, at once: that every session somebody began before a moment is over, that one sign-in is and no other, or what somebody lets that service know now. `@fairgarden/policy/signals` has `sendEvent()` for it, with CAEP's `session-revoked` and `token-claims-change`, and `receiveEvent()` takes them with `id`. `newerClaims()` says which claims to take, of an event and of a sign-in alike. Any other service can still say only that somebody has to sign in again ([#24](https://github.com/fairgarden/policy/pull/24))
- `receiveEvent()` refuses what it took before: an event with a `sub` or an `exp`; one whose subject or `jti` is not 1 to 255 printable ASCII characters; one with no `event_timestamp`, or one that is not a number of seconds or is over a minute ahead; one with no `events`; and `session-revoked` beside `token-claims-change`. `revokeSessions()` never sent any of these. A clock may now be a minute ahead. Where the keys to check an event with cannot be had, that is logged and answered 503, and no longer as a bad signature ([#24](https://github.com/fairgarden/policy/pull/24))

## 0.1.0-alpha.6

- A service can ask an organization's own policies, in place of rules it ships: `createPolicy()` takes the `standards` its decisions are, and answers by its built-in rule where the documents say nothing. `package` is optional. `asksIn()` gives what a policy has to be told, for somebody to say what the service cannot know. A permission whose rule has no answer is no, and an OPA server that has not loaded its policy is asked again later ([#22](https://github.com/fairgarden/policy/pull/22))
- **Breaking:** a policy that answers a standard says its `custom.kind`, or the build refuses it. So are rules added to a service's package that no service there ships and nothing asks: they would decide nothing ([#22](https://github.com/fairgarden/policy/pull/22))
- A service deployed again with another policy goes by what it was last given until it has been given its own. Before, it went by what it was deployed with for that time, whatever had been adopted since. A `DeliveryStore` has `last()` for it ([#22](https://github.com/fairgarden/policy/pull/22))
- **Breaking:** `pagesIn()` gives a page's title without its section number, and says where it is in `cited`, with an `id` to link to it by and the `policy` it is. Its links go to the other pages shown, and one to a page that is not shown no longer names it. A page that has one item of a section is read as that ([#22](https://github.com/fairgarden/policy/pull/22))
- A service can write drafts of the policies it goes by for somebody who lets it: `@fairgarden/policy/drafting` has both sides, signed as a delivery is, for one person, one policy and what it says ([#22](https://github.com/fairgarden/policy/pull/22))
- A service can tell another at once that somebody has to sign in there again, as when what they are to the organization has changed: `@fairgarden/policy/signals`, with CAEP's `session-revoked` event, pushed between the services of a site ([#22](https://github.com/fairgarden/policy/pull/22))

## 0.1.0-alpha.5

- A bundle of any size loads. Before, one whose rules had more than about 260 KB to say could not be loaded by a service, as an organization's with a parent's beneath it has. `fg-policy build` now opens what it built, and fails where no service could ([#17](https://github.com/fairgarden/policy/pull/17))
- Smaller bundles for a service to run: `fg-policy build --minify` writes one without what is only for people to read, and `--split` one for each namespace's decisions, as `membership.fairgarden.org`, both in Brotli. A service given one namespace's is refused any other decision, rather than answered by its built-in rule. The whole bundle stays beside it, for any opa to read ([#18](https://github.com/fairgarden/policy/pull/18))
- What a policy says is read only when somebody asks to see it, or to keep a revision not kept yet, so a service's first decision no longer waits for it. `bundle()` gives the whole bundle, to share ([#18](https://github.com/fairgarden/policy/pull/18))
- A service can be given the policy as it is now, and not only as it was when deployed. `@fairgarden/policy/delivery` has both sides: signed with the keys the services publish already, kept in the service's own database, and answered for only once it is there. `rebuild()` compiles a built bundle again with other documents in it ([#19](https://github.com/fairgarden/policy/pull/19))
- A service shows anyone its own part of the policy and no more. `forAnyone()` and `bundleForAnyone()` take the packages it decides by and the standards it is about, and show those wherever they are kept. Of what they go by, they leave out what is in a private repository or was adopted since the build; and always any package that says `custom.withheld: true` in its METADATA. `custom.shown_by` names the service that shows a policy, in place of its standard. The words a policy is read from, in the `page.md` beside it, are in the bundle too, and `pagesIn()` gives them with their Rego, to read as a document. What says so only later is no longer shown as it was built, with the policy as it is now given as `latest`. A build finds out whether each layer's repository is public ([#19](https://github.com/fairgarden/policy/pull/19))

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
