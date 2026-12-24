# `rui/`: Reverse UI stand-ins

Reverse UI is licensed, and its source must never be committed here (CLAUDE.md, blocker B5).
Until B5 is answered, these are **our own re-implementations** of the effects from mock 7,
each tagged with `data-rui="<ComponentName>"`. Once B5 is cleared, a component here can wrap the
real `@reverse-ui/react` export instead, keeping the same props so callers don't change.
