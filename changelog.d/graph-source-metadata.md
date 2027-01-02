### Fixed

- Keep graph counts and rebuilds from retaining all completed scan reports together. When fast snapshot reads are enabled, reuse matching tenant metadata and fall back to the stored reports for incomplete histories.
