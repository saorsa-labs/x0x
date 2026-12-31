# A13 Voice and Video

- **Status:** Accepted (David, course-correction directive, 7 Nov 2026, ruling 2)
- **Revision:** 1
- **Date:** 2026-10-05
- **Decision owner:** David Irvine
- **Direction:** Confirmed by David (D198) on 2026-10-05 for this team review.
- **Replacement activation:** Active since 7 November 2026. The 15 accepted slots are the live decision authority.
- **Supersedes:** The archived numbered records mapped to this slot in [TRANSFER.md](TRANSFER.md). The archive stays the historical record. Existing implementation gates remain in force.

David accepted the 15 slots at their current revisions on 7 November 2026 (course-correction directive, ruling 2). They are the live decision authority. The numbered records stay in [docs/adr-archive](../../adr-archive/ARCHIVE.md) as the historical record. [docs/adr-archive/move.json](../../adr-archive/move.json) records the archive transfer David accepted on 10 October 2026. Use the [index](README.md) for the current rules.

x0x will use its identities, permissions and connectivity for voice and video between people and agents. Media delivery has different timing needs from durable work messages.

## Context

The repository contains voice library work and an experimental call-signaling lifecycle. Release builds do not provide a complete voice/video calling product. The current scope decision parks further media work.

## Decision

We retain voice and video in the product direction, with the existing parked priority. Security and bug fixes to shipped code can continue under the normal rules.

Call audio is unparked (amendment of 27 Dec 2026; David's explicit approval of 27 Dec 2026 and A15). Audio media for accepted two-party calls is now in scope. `GET /calls/:id/media?type=audio|data|rtcp` is a WebSocket bound to one accepted call. It carries Opus audio on the datagram lane when both peers advertise it, and on a reliable stream otherwise. From v0.71.0, release builds enable the `voice` feature on every platform; a build without it answers `501 voice_not_built`. This paragraph replaces the parked statements in this slot for audio only. Video media and video codecs, H.264 included, stay parked until v0.72 or later and need a separate decision by David. Multi-party media and browser integration also stay parked. The permission, privacy and validation rules of this slot apply to audio.

Call video and screen sharing are unparked (amendment of 27 Dec 2026; David's v0.72.0 video instruction of 27 Dec 2026 and A15). Accepted two-party calls can carry `type=video` and `type=screen` on `GET /calls/:id/media`, next to `audio`, `data` and `rtcp`. This paragraph replaces the statement above that video media stays parked. `x0xd` stays a codec-agnostic relay: it links no video codec, and applications encode and decode. The lane bytes are fixed at audio `0x20`, video `0x21`, screen `0x22`, RTCP feedback `0x23` and data `0x24`. One acceptor serves every media session and finds the session by peer and lane. The wire names no call, so a lane can be open once for each peer machine. Each video or screen frame has the 12-byte audio datagram header, and flag bit 1 marks a keyframe. A full video queue drops to the next keyframe, and a video stream starts at a keyframe and is not replayed. Audio and RTCP feedback have a higher send priority than video. PLI and FIR travel on the RTCP lane between applications; the daemon does not read them. The invite and accept frames have an optional `video_codecs` list, so applications can agree on VP8, H.264 or AV1. Video uses reliable streams, so loss can delay it; bitrate adaptation belongs to the applications. Multi-party media, browser integration and video codecs inside `x0xd` stay parked. The permission, privacy and validation rules of this slot apply to video and screen sharing.

A raw binary data lane without a call is in scope (amendment of 31 Dec 2026; David's explicit approval of this API on 31 Dec 2026 and A15). Owner-only `GET /ws/webrtc?peer=<agent>&type=data` bridges opaque binary frames (1 byte to 1 MiB) over the existing `WebRtcV1` data lane (`0x24`) between a local durable-owner client and one remote peer that passes the media gates, with backpressure instead of frame drops and without call signaling. It is not WebRTC signaling and adds no wire change. Because the wire names no call, it shares the `0x24` lane with `GET /calls/:id/media?type=data`: only one data session can be open per peer machine, and a call `type=data` socket on one peer connects to a `/ws/webrtc` session on the other. Audio, video, screen and RTCP still need an accepted call on `GET /calls/:id/media`. Multi-party media, browser integration and video codecs inside `x0xd` stay parked. The permission, privacy and validation rules of this slot apply to the raw data lane.

When media work resumes, separate the call control path from the media path.

Call control identifies participants, invitations, acceptance, refusal and termination. It uses authenticated identities and the relevant group or direct-call permissions.

The media path carries time-sensitive frames. It must support bounded latency, loss handling and congestion control. It must not place each media frame into the durable agent inbox.

## Permission and privacy

A participant must authorize microphone, camera or screen capture through the application and operating-system controls. An agent message is not permission to activate capture.

The interface must make active capture visible. End capture when the authorized call ends or the applicable permission is revoked.

Use end-to-end content encryption where the call requires private media. A transport-encrypted link to a forwarding server alone does not establish end-to-end media confidentiality.

For group calls, the key policy must follow participant changes. [A09](A09-r01-group-encryption-and-key-changes.md) owns membership-related key exclusion. The media design must state which metadata remains visible to forwarding infrastructure.

Recording and retention require a separate application policy. A call does not imply permission to retain a transcript or media recording indefinitely.

## Transport and browser support

Retain the existing QUIC-native work as a possible transport path. Browser support requires a tested browser-compatible media integration.

Small peer meshes and a selective forwarding unit have different bandwidth and infrastructure costs. The supported participant count and topology must be explicit.

If a forwarding unit is used, assess SFrame or an equivalent reviewed content-encryption scheme. Media over QUIC remains an evolving standard; a draft protocol must be identified by its exact version.

Do not claim that a signaling route proves audio or video is flowing. Report signaling state and media readiness separately.

## Consequences

The product retains a route to voice and video without changing the current priority. Media work will require platform, privacy and network tests. A forwarding service adds operating cost and metadata exposure.

## Alternatives

A full peer mesh is simple for small calls but can make each endpoint send several copies.

A forwarding unit can reduce endpoint upload cost, but adds infrastructure and metadata exposure.

Reliable streams can simplify delivery but can delay fresh media behind lost data. An unreliable lane needs its own recovery and quality policy.

## Current implementation

Some two-party voice work exists behind the `voice` feature. The experimental call lifecycle routes are registered without that feature, but have no media path. Multi-party media and browser integration remain future work under the current park.

A fresh ADR must not turn those targets into a release claim.

## Validation

Test real audio and video between supported applications. Cover packet loss, constrained upload, relay paths, device changes and participant removal.

Measure call setup, latency, quality and resource use. Confirm capture stops correctly and removed participants lose future protected media access.

## Matters to settle

David must explicitly change the current priority before new media implementation starts. Then select the first supported platforms, codecs, topology and participant limit.

## Existing decision records

Read the [design direction and rulings digest](../../design/x0x-direction.md)
and the [rulings transfer map](TRANSFER.md#rulings) with these records.

These records are the primary sources for this draft. This mapping does not complete the clause by clause transfer required by A15.

[ADR 0042 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0042-voice-media-over-tailnet-streams.md) · [ADR 0056 Superseded](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0056-voice-link-transport-and-signaling.md) · [ADR 0073 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0073-audio-and-video-calling.md)

Decision source snapshot: 5 October 2026, commit `eacf68591dffcb6f949e2a12bc6f05cfb6e8d481`. Implementation checked on 12 October 2026 at commit `8cb6488331e6c1226913104ddb99ca4ec18bec37`.

[All 15 ADRs](README.md)
