# Product and interaction design

## Entrance

The default `/` route is a full-bleed illustration, not a marketing page. The only controls are six bottom links and a centered inline mountain mark. The user can enter immediately, scroll from the Signal Pass observatory through the snowy arch to the island relay, reverse the movement, or return to the beginning with the mountain. No autoplay, remote image fetch, text overlay, hidden sign-up or tracking script is required.

- `dashboard/src/components/Dive.tsx` creates 19 absolutely positioned layers from 13 distinct WebP sources up front. Reused stairs and people share images; tree halves are clipped. Decode settles or a five-second safety timeout reveals the scene. Jost 500 is inlined as a WOFF2 data URL. `dive.css` contains the lilac/ink palette, full viewport sticky card, 16:9 cover frame, navigation reveal and responsive exceptions.
- Normal motion uses bundled Lenis 1.1.13 with manual animation frames, `lerp=.085`, `wheelMultiplier=.9`. A 420vh track drives clamped progress, with end padding and a two-part monotone cubic Hermite curve meeting at .42. Position is recomputed from scroll, not accumulated. Dynamic feather masks protect the figures painted into the hall. The cave's wall is independent of its lake, and the arch seal follows translation/scale. No independent time-based travel.
- `prefers-reduced-motion: reduce` removes the extended track, animations and Lenis loop. It renders the fixed .42 composition and responds to resize. Portrait navigation wraps with a dedicated mountain row; landscape uses a compact row with extra safeguards at narrow widths. Keyboard links remain real hash anchors, without dependence on the illustration's pointer handling. Images are decorative (`alt=""`). The bundled scene is GPU-intensive; qualify on low-memory phones, keyboard-only and screen-reader setups before release. See [artwork manifest](ARTWORK.json).

![Signal Pass observatory at the start of the full-screen scroll](images/monastery.webp)

![Lake and flag composition at the end of the scroll](images/gate.webp)

## Console

The console uses a separate, lazily loaded workspace. Its side navigation, typography, violet accents and mountain motif carry through the entrance without putting motion behind operational data. Theme selection is local; credentials are not. Server data is loaded with React Query. Socket messages trigger coalesced refreshes; errors are shown as connection or permission errors, never substituted with fabricated live data.

| Route | Operator task |
|---|---|
| `/#/overview` | Read current risk, active severity, pod posture and node density. Select a node or open a threat detail. |
| `/#/threats` | Filter and page the alert list, inspect evidence, compare response impact and triage in bulk. An escalation is an analyst workflow, not a stronger enforcement tier. |
| `/#/matrix` | Inspect tactics, mapped techniques and marked gaps. Open a technique to view related alerts and mitigations. |
| `/#/profiles` | Compare learned vs current process edges and destinations; view the D3 network and anomaly history. |
| `/#/reports` | Compare volumes, affected workloads, detection/response timing and reviewed false positives. Export analyst reports. |
| `/#/rules` | Inspect source, severity and mapping; create or version-edit API rules when authorized. |

**Impact** is a read-only comparison in each threat drawer, not a mode selector for the controller. The four tabs change explanatory text locally over one observation snapshot. The separate admin override starts at Alert and does not inherit the preview selection. Disruptive options show a summary for the actual selection and the console disables confirmation while that estimate is unavailable or refreshing. This interface safeguard is not a policy boundary.

![Comparing the quarantine plan without queuing it](images/impact.webp)

Keep the cluster mode and response status visible. Never make a simulated decision appear to be live containment. Keep destructive operations behind a separate reason-and-confirm dialog with server authorization. After an unknown result, refresh the authoritative object before any retry. Dark mode and the compact mobile controls must remain functional when adding pages.
