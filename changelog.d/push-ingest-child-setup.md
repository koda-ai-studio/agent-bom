### Fixed
- Importing the push-ingest child module no longer changes the importing process. Its set-up (the cross-process writer lock, the parent watchdog, clearing commit hooks and scan announcements) runs only in a pool child, so a process that imports every module keeps its commit warm-ups.
