import type { UnifiedEdge } from "./graph-schema";

export const PAGE_SIZE = 4;
type Route = UnifiedEdge[];

// The trace includes intermediate prefixes for single-step review. In the map
// each leaf represents one route. Keep branches sharing a trunk consecutive.
export function branchRoutes(paths: Route[], reverse: boolean) {
  type Branch = {children: Map<UnifiedEdge,Branch>; path?:Route};
  const root: Branch={children:new Map()};
  for (const path of paths) {
    let current=root;
    for (const edge of reverse ? path.slice().reverse() : path) {
      const child:Branch=current.children.get(edge) ?? {children:new Map()};
      current.children.set(edge,child);
      current=child;
    }
    current.path=path;
  }
  const leaves:Route[]=[];
  function collect(branch:Branch) {
    if (!branch.children.size && branch.path) leaves.push(branch.path);
    branch.children.forEach(collect);
  }
  collect(root);
  return leaves;
}

type Cell = { id: string; first: number; last: number; level: number; routes: Route[] };
type Wire = { edge: UnifiedEdge; from: Cell; to: Cell; routes: Route[] };

export function branchLayout(routes: Route[], reverse: boolean) {
  const cells = new Map<string,Cell>();
  const wires = new Map<string,Wire>();
  const depth = Math.max(0,...routes.map(p => p.length));
  routes.forEach((path,row) => {
    let parent: Cell | undefined;
    const key: string[] = [];
    for (let step=0;step<=path.length;step++) {
      const level = reverse ? depth-step : step;
      const edge = path[reverse ? path.length-step : step-1];
      const id = edge ? (reverse ? edge.source : edge.target) : (reverse ? path.at(-1)!.target : path[0]!.source);
      if (edge) key.push(edge.id);
      const token = JSON.stringify(key);
      const cell: Cell = cells.get(token) ?? {id, first:row, last:row, level, routes:[]};
      cell.last=row;
      cell.routes.push(path);
      cells.set(token,cell);
      if (parent && edge) {
        const wire = wires.get(token) ?? {edge, from:reverse?cell:parent, to:reverse?parent:cell, routes:[]};
        wire.routes.push(path);
        wires.set(token,wire);
      }
      parent=cell;
    }
  });
  return {depth, cells:[...cells.values()],wires:[...wires.values()]};
}
