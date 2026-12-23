### Fixed

- Allow the screenshot input check to read a host-owned checkout in Alpine CI. Limit Git trust to the repository root for that one read.
- Run the graph paint budget separately from other browser smoke tests while retaining the two-second limit on every sample.
- Check Node.js signing and screenshot digest parity inside Alpine on pull requests and merge groups.
