# Himayati (حمايتي) — V6.1 Launch Compatibility

An early-stage iOS tweak running inside the Roblox guest process hosted by LiveContainer/TweakLoader. It is not a device-wide firewall.

## Existing HTTP policy
- Hooks `NSURLSessionTask -resume` and selected legacy `NSURLConnection` APIs.
- Strict mode starts enabled and blocks non-Roblox HTTP(S) hosts only on those hooked paths.
- Balanced mode blocks selected high-confidence credential/webhook indicators and warns on ordinary third-party writes.
- These rules can break legitimate third-party game services.

## Launch-compatibility change (V6.1)
- The C-level `%hookf` observers for Network.framework and CFNetwork are disabled in this compatibility build to reduce launch-time hook risk.
- The core Objective-C hooks remain: `NSURLSessionTask -resume` and selected legacy `NSURLConnection` APIs.
- The dashboard therefore no longer reports NW/CF observer counters. Network.framework and CFNetwork connection-creation events are not monitored in this build.
- HTTP coverage remains partial and is not a device-wide firewall.

## Static Lua tools
- `tools/scan_lua.py` scans visible Lua text without executing it.
- `tools/audit_lua_chain.py` can optionally fetch HTTPS loader stages as text only, with bounded limits and without cookies or authorization headers.

## Coverage limits
The compatibility build limits interception to the core Objective-C URLSession and selected NSURLConnection paths. It does not monitor Network.framework/CFNetwork connection creation and does not cover NWConnectionGroup, BSD/raw sockets, WebSocket/WebRTC/QUIC, custom native Delta/Executor networking, other apps, or traffic Roblox itself needs to send to its own servers.

Read `SECURITY_MODEL_AR.md` and `INSTALL_AR.md` before installation.
## Controlled build
- This public repository is a clean source snapshot of Himayati V6.1. It does not include the original private repository's Git history.
- The workflow runs only through Actions → Build Himayati V6.1 → Run workflow; there is no `push` trigger.
- Choose the `main` ref and explicitly enable `confirm_build`. If it remains unchecked, the build job is skipped and no runner is assigned.
- The build pins the `iPhoneOS16.5.sdk` archive by Theos SDK release and asset IDs, with an iOS 15.0 deployment target.
- The workflow uses the explicit `ubuntu-24.04` runner label and pins GitHub Actions to full commit SHAs.
- The workflow builds and uploads a V6.1 Dylib and a complete source bundle. It does not run automatically for routine source edits.
- Artifacts are retained for 7 days.
- **Build status:** Previous V6 build #5 compiled, but the user reported a launch crash on-device. V6.1 is a compatibility rebuild with optional C function hooks disabled; its device behavior is not yet verified.
- No license file is included. Public visibility allows viewing and forking through GitHub, but does not grant additional reuse rights beyond applicable law and GitHub's terms.
