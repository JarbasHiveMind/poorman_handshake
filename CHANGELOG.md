# Changelog

## [2.0.6a2](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.6a2) (2026-12-25)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.6a1...2.0.6a2)

**Merged pull requests:**

- docs: rewrite the README and add a docs folder [\#46](https://github.com/JarbasHiveMind/poorman_handshake/pull/46) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [2.0.6a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.6a1) (2026-12-23)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.5a2...2.0.6a1)

**Merged pull requests:**

- fix: keep a secret out of its encoding error [\#44](https://github.com/JarbasHiveMind/poorman_handshake/pull/44) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [2.0.5a2](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.5a2) (2026-12-22)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.5a1...2.0.5a2)

**Merged pull requests:**

- test: cover the creation mode and input kinds of private key files [\#42](https://github.com/JarbasHiveMind/poorman_handshake/pull/42) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [2.0.5a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.5a1) (2026-12-22)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.4a1...2.0.5a1)

**Closed issues:**

- export\_RSA\_key writes a private key with umask permissions \(0644 on umask 022\) [\#39](https://github.com/JarbasHiveMind/poorman_handshake/issues/39)

**Merged pull requests:**

- fix: create private RSA key files owner-only [\#40](https://github.com/JarbasHiveMind/poorman_handshake/pull/40) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [2.0.4a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.4a1) (2026-11-13)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.3a1...2.0.4a1)

**Merged pull requests:**

- fix\(tests\): drop tests/\_\_init\_\_.py so build\_tests imports the wheel [\#36](https://github.com/JarbasHiveMind/poorman_handshake/pull/36) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [2.0.3a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.3a1) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.2a1...2.0.3a1)

**Merged pull requests:**

- fix: PasswordHandShake refuses its own envelope sent back to it [\#33](https://github.com/JarbasHiveMind/poorman_handshake/pull/33) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [2.0.2a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.2a1) (2026-09-16)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.1a1...2.0.2a1)

**Closed issues:**

- Password strength check rejects long machine secrets [\#23](https://github.com/JarbasHiveMind/poorman_handshake/issues/23)

**Merged pull requests:**

- fix: HandShake.receive\_and\_verify raises on a bad signature [\#32](https://github.com/JarbasHiveMind/poorman_handshake/pull/32) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [2.0.1a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.1a1) (2026-09-10)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.0a3...2.0.1a1)

**Merged pull requests:**

- fix: score bounded prefix in zxcvbn calls instead of raising on long secrets [\#30](https://github.com/JarbasHiveMind/poorman_handshake/pull/30) ([JarbasAl](https://github.com/JarbasAl))

## [2.0.0a3](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.0a3) (2026-08-15)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.0a2...2.0.0a3)

**Merged pull requests:**

- docs: add AGENTS.md with per-repo agent conventions [\#28](https://github.com/JarbasHiveMind/poorman_handshake/pull/28) ([JarbasAl](https://github.com/JarbasAl))
- perf: memoize load\_RSA\_key by path + content digest [\#27](https://github.com/JarbasHiveMind/poorman_handshake/pull/27) ([goldyfruit](https://github.com/goldyfruit))

## [2.0.0a2](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.0a2) (2026-07-31)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/2.0.0a1...2.0.0a2)

**Merged pull requests:**

- docs: rewrite README in Simplified Technical English [\#25](https://github.com/JarbasHiveMind/poorman_handshake/pull/25) ([JarbasAl](https://github.com/JarbasAl))

## [2.0.0a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/2.0.0a1) (2026-07-04)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/1.1.0a2...2.0.0a1)

**Breaking changes:**

- feat!: refuse low-entropy guessable passwords in PasswordHandShake [\#20](https://github.com/JarbasHiveMind/poorman_handshake/pull/20) ([JarbasAl](https://github.com/JarbasAl))

## [1.1.0a2](https://github.com/JarbasHiveMind/poorman_handshake/tree/1.1.0a2) (2026-07-04)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/1.1.0a1...1.1.0a2)

**Merged pull requests:**

- docs: security analysis of the handshake constructions [\#18](https://github.com/JarbasHiveMind/poorman_handshake/pull/18) ([JarbasAl](https://github.com/JarbasAl))

## [1.1.0a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/1.1.0a1) (2026-07-04)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/1.0.2a5...1.1.0a1)

**Merged pull requests:**

- feat: Noise \(XXpsk2/KKpsk0\) handshake primitive for HiveMind protocol v3 [\#17](https://github.com/JarbasHiveMind/poorman_handshake/pull/17) ([JarbasAl](https://github.com/JarbasAl))

## [1.0.2a5](https://github.com/JarbasHiveMind/poorman_handshake/tree/1.0.2a5) (2026-06-20)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/1.0.2a3...1.0.2a5)

**Merged pull requests:**

- ci: modernize publish workflows \(drop setup.py build\) [\#15](https://github.com/JarbasHiveMind/poorman_handshake/pull/15) ([JarbasAl](https://github.com/JarbasAl))
- build: migrate setup.py → pyproject.toml [\#14](https://github.com/JarbasHiveMind/poorman_handshake/pull/14) ([JarbasAl](https://github.com/JarbasAl))

## [1.0.2a3](https://github.com/JarbasHiveMind/poorman_handshake/tree/1.0.2a3) (2026-06-05)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/1.0.2a2...1.0.2a3)

**Merged pull requests:**

- docs: zero-to-hero README + protocol reference [\#11](https://github.com/JarbasHiveMind/poorman_handshake/pull/11) ([JarbasAl](https://github.com/JarbasAl))

## [1.0.2a2](https://github.com/JarbasHiveMind/poorman_handshake/tree/1.0.2a2) (2026-06-04)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/1.0.2a1...1.0.2a2)

**Merged pull requests:**

- Add README, CI workflows, and unit tests [\#9](https://github.com/JarbasHiveMind/poorman_handshake/pull/9) ([JarbasAl](https://github.com/JarbasAl))

## [1.0.2a1](https://github.com/JarbasHiveMind/poorman_handshake/tree/1.0.2a1) (2025-12-18)

[Full Changelog](https://github.com/JarbasHiveMind/poorman_handshake/compare/1.0.1...1.0.2a1)

**Merged pull requests:**

- Configure Renovate [\#3](https://github.com/JarbasHiveMind/poorman_handshake/pull/3) ([renovate[bot]](https://github.com/apps/renovate))



\* *This Changelog was automatically generated by [github_changelog_generator](https://github.com/github-changelog-generator/github-changelog-generator)*
