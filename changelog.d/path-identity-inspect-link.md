### Fixed
- "Inspect the exposed agent" on an attack path now opens the recorded agent node in the path's snapshot instead of an inventory name lookup that returned "Agent not found" for graph-only agents; users and service accounts are no longer sent to the agent inventory.
- A focused agent view (`agent=`) asks the server for that agent's paths across the whole ranked queue, instead of filtering whichever pages were loaded.
