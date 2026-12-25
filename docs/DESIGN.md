# Dashboard design

[Documentation](README.md) · [Using Cogwheel](USING.md) · [Run the web app](../apps/cogwheel-web/README.md)

A household should be able to find out whether filtering is working, investigate a
blocked page and undo a change from a phone. Keep the current state, the historical
numbers and the controls visually distinct. Preserve that distinction when only part
of the API is reachable.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshot-overview-dark.png">
  <img src="assets/screenshot-overview.png" alt="Protection status next to a 24-hour traffic chart. Below them are devices, lists, the DNS address and two domain rankings.">
</picture>

[Light](assets/screenshot-overview.png) · [Dark](assets/screenshot-overview-dark.png) · [Phone](assets/screenshot-mobile.png) · [Activity](assets/screenshot-activity.png)

## 1. Components

Start with the existing patterns. Keep API calls and household decisions out of the
low-level controls.

| Layer | What belongs there |
| --- | --- |
| [Layout](../apps/cogwheel-web/src/components/layout/) | Navigation, protection status and controls, theme, persistent warnings |
| [Shared patterns](../apps/cogwheel-web/src/components/app/) | Page heading, section, form, responsive table, row menu and confirmation |
| [Controls](../apps/cogwheel-web/src/components/ui/) | Local adaptations of Shark UI built on Ark UI, with keyboard and focus handling |
| [Screens](../apps/cogwheel-web/src/routes/) | Page-specific content, links and actions |
| [Data](../apps/cogwheel-web/src/data/) | Snapshots, refreshes, retries and writes |

Use a link to change location and a button to take an action. Give a row with
secondary actions a named menu. Keep switches, disclosure controls and links
independently operable. Only an explicit control should trigger a write.

## 2. Colour

The [theme variables](../apps/cogwheel-web/src/index.css) define all shared colours.
Panels and rows use translucent fills over a cool, diffuse background. The sidebar
stays dark in both themes. The active destination and selected segment use an
inverted fill with legible text. Keep red, amber and green for status.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--background` | `#e9edf3` | `#101318` | Base behind the page |
| `--foreground` | `#13171e` | `#f6f8fd` | Headings, values and body text |
| `--muted-foreground` | `#4d5868` | `#bbc5d4` | Hints and metadata |
| `--card` | White at 66% | `#29303c` at 79% | Section background |
| `--surface` | White at 84% | `#455062` at 57% | Rows, fields and quiet controls |
| `--ring` | `#0253b5` | `#9dcaff` | Keyboard focus |

Pair status dots with text. Use the matching foreground token for a warning,
error or success label. A successful action can turn off protection, so confirmation
ticks stay neutral. Distinguish filtering decisions from service outages.

The [protection panel](../apps/cogwheel-web/src/routes/overview/overview.css)
uses a static dotted pattern and a dark backing behind text. Blue denotes the
ordinary view, amber calls for attention and red signals a problem. The heading and
details always explain the actual state. Only the neighbouring chart encodes hourly
data. Use its own legend and value labels.

## 3. Typography

Inter Variable ships in the bundle. Use the system monospace stack for technical
values including IP addresses and configuration keys. Use tabular numbers for
changing totals, times and countdowns.

Use one `h1` per screen and `h2` for sections. Keep body copy at 0.875rem or larger
and reserve smaller type for short labels and metadata. Scale the large counts to
fit their container, including local number separators. Let instructions and names
wrap. Keep the full hostname or address available when a table cell must truncate.

## 4. Shape, elevation and motion

- Separate large rounded sections, data rows and the background with tone and
  space. Save visible edges for controls, selection and focus where useful.
- Keep blur on the sidebar and small floating surfaces. The `.frost` class
  combines 20px blur with 130% saturation. A long table should scroll without
  applying a backdrop filter to each row. Use shadows for floating overlays.
- For increased contrast or reduced transparency, render solid surfaces and
  remove the decorative pattern. Preserve selected segments, switch thumbs,
  focus and the two chart series in forced colours.
- Default transitions take 150ms. Focus must be instant. Honour reduced motion
  and keep live rows still while a reader is interacting with them.

## 5. Layout and spacing

The page shell is at most 1440px wide. It has 16px, 24px or 36px of horizontal
padding depending on viewport width. The standard section inset is 24px with
16px gaps. Below 40rem those become 16px and 12px.

Below 48rem the navigation is a modal drawer. Above that it is an inset sidebar
or an icon rail. The initial desktop view expands from 64rem and remembers an
explicit choice. Keep warnings and the Resume action reachable when navigation
is compact. Phone menus close after navigation.

Choose columns using the available **content width**. Overview pairs protection
with hourly traffic from 42rem of page content. The DNS address, device and list
summaries, and the two domain rankings wrap independently. Switch a dense table
to a purpose-built narrow row before its fields compete for space. With large
text, put controls below the name and metadata as needed.

## 6. The five screens

| Screen | First task | Details to preserve |
| --- | --- | --- |
| [Overview](../apps/cogwheel-web/src/routes/overview.tsx) | Check protection | First-run DNS setup, unfiltered devices, pause timing, hourly counts, domain menus, copyable address |
| [Activity](../apps/cogwheel-web/src/routes/activity.tsx) | Find a request and its reason | Device, domain and verdict filters in the URL, live connection state, held rows, history and Why? |
| [Devices](../apps/cogwheel-web/src/routes/devices.tsx) | Name a client or change its filtering | Full IPv4 or IPv6 address, assigned lists, device rules, staged edits and cancellation |
| [Lists](../apps/cogwheel-web/src/routes/lists.tsx) | Check a name or update a list | List health, refresh and subscription actions, household rules, optional AI review and spending limit |
| [Settings](../apps/cogwheel-web/src/routes/settings.tsx) | Inspect the running configuration | Read-only settings, environment keys, upstream privacy, retention and separately confirmed log clearing |

On supported Apple platforms, Command plus 1 through 5 selects the corresponding
screen. The slash key focuses the current screen's search field outside text entry.
Opening a device or naming an address has a linkable URL.

**Protection.** Use a single [protection summary](../apps/cogwheel-web/src/components/layout/protection-state.ts)
for navigation and Overview. A current pause takes priority over historical blocked
counts. Confirm a pause for all devices. If the current status goes away, dismiss
the confirmation. A failed read of the device list means coverage is unknown even
if Overview still answers.

**Activity.** Keep one event stream for the open screen. Batch incoming rows
and hold them while a menu is open, focus is in the list, the user is reading
older rows or Live is off. Keep the “Show new” action reachable without covering
the search field or the first row. Announce connection changes, never every query.

**Changes.** Describe the affected device or household and the consequence of a
destructive action. Name any device that depends solely on a list being disabled.
Restore a switch on failure. Show the server's explanation. Offer Undo for ten
seconds on quick-rule changes and verify the rule before restoring a previous value.

**Privacy.** Explain which domains leave the network, who receives them, who pays,
and the limits of retention guarantees before enabling AI review. Attribute
confidence to the model. “Lists decide” means the model deferred to list policy.

## 7. Accessibility floor

- Provide a skip link to the main landmark, real headings, a named navigation
  landmark and visible focus. The default focus outline is 2px with a 2px offset.
  Draw it on the visible control when the input itself is hidden.
- Check contrast over the actual composited background in both themes. Aim for
  at least 4.5:1 for body copy and placeholders, 3:1 for large text, and 3:1
  for meaningful graphics and control boundaries.
- Give icon buttons accessible names and tooltips on keyboard focus and hover.
  Give touch controls at least 44 by 44 CSS pixels of hit area.
- Let arrow keys, Home and End select hours with spoken values. Keep roving
  row menus reachable by keyboard. Escape dismisses a menu or dialog and
  returns focus. Trap focus in a modal, including the phone drawer.
- Explain outages persistently and show last-known values only when available.
  A failed or missing ranking cannot establish that someone cleared history.
  Keep error messages readable and Dismiss reachable with double-size text.

## 8. Review checklist

1. Follow the [web test instructions](../apps/cogwheel-web/README.md#check-a-change).
   Exercise the production build using a synthetic household.
2. Inspect both themes and system appearance. Switch the OS theme with the phone
   drawer closed. Check motion, transparency, forced colours and keyboard focus.
3. Test 320px, a common phone width, tablet and wide desktop. Enlarge text to
   200%. Try long domains, a full IPv6 address and unusually large counts.
4. Check first use, empty data, pending requests, cached responses, a single
   failed endpoint, full disconnection and recovery. Confirm stale actions
   cannot reappear after recovery.
5. On a disposable instance, verify a real lookup, the decision shown in
   Activity, a device-specific rule, Undo and pause/resume. Keep screenshots
   free of household history, identifiers and credentials.
