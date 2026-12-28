### Fixed

- Defender can quarantine a reviewed fleet record when storage uses the UTC offset `+00:00` and the API returns `Z`. A changed revision or a repeated request still fails.
