# Himayati (حمايتي) — V6 Network Visibility

An early-stage iOS tweak running inside the Roblox guest process hosted by LiveContainer/TweakLoader. It is not a device-wide firewall.

## Existing HTTP policy
- Hooks `NSURLSessionTask -resume` and selected legacy `NSURLConnection` APIs.
- Strict mode starts enabled and blocks non-Roblox HTTP(S) hosts only on those hooked paths.
- Balanced mode blocks selected high-confidence credential/webhook indicators and warns on ordinary third-party writes.
- These rules can break legitimate third-party game services.

## V6 network visibility
- Observes `nw_connection_create` and records an endpoint hostname when available.
- Observes selected legacy CFNetwork HTTP message and read-stream creation APIs.
- Records only a bounded hostname or a generic endpoint type. It does not record URL paths, queries, headers, request bodies, or transferred payloads.
- These are creation/initialization events, not proof that a connection completed or transferred data.
- NW/CF counters can overlap URLSession activity because Apple's networking layers build on one another. Do not sum them as unique connections.

## Static Lua tools
- `tools/scan_lua.py` scans visible Lua text without executing it.
- `tools/audit_lua_chain.py` can optionally fetch HTTPS loader stages as text only, with bounded limits and without cookies or authorization headers.

## Coverage limits
V6 adds partial visibility, not universal interception. It does not guarantee coverage of every Network.framework or CFNetwork path, NWConnectionGroup, BSD/raw sockets, WebSocket/WebRTC/QUIC, custom native Delta/Executor networking, other apps, or traffic Roblox itself needs to send to its own servers. It does not block the new NW/CF observations.

Read `SECURITY_MODEL_AR.md` and `INSTALL_AR.md` before installation.
## Controlled build
- This public repository is a clean source snapshot of Himayati V6. It does not include the original private repository's Git history.
- The workflow runs only through Actions → Build Himayati → Run workflow; there is no `push` trigger.
- Choose the `main` ref and explicitly enable `confirm_build`. If it remains unchecked, the build job is skipped and no runner is assigned.
- The build pins the `iPhoneOS16.5.sdk` archive by Theos SDK release and asset IDs, with an iOS 15.0 deployment target.
- The workflow uses the explicit `ubuntu-24.04` runner label and pins GitHub Actions to full commit SHAs.
- The workflow builds and uploads a Dylib and a complete source bundle. It does not run automatically for routine source edits.
- Artifacts are retained for 7 days.
- **Build status:** V6 compiled successfully in GitHub Actions run [#5](https://github.com/km7ghgc9ry-gif/himayati-v6-public/actions/runs/50414914871). All 42 tests passed; the ARM64 Dylib and complete bundle were generated and checksum-verified. The output targets iOS 15.0 using the iPhoneOS 16.5 SDK. It has **not** been installed or runtime-tested on an iPhone.
- No license file is included. Public visibility allows viewing and forking through GitHub, but does not grant additional reuse rights beyond applicable law and GitHub's terms.
