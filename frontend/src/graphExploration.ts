type Connection = { id: string; source: string; target: string };
type Step = { from: string; to: string; edgeId: string };
type Visit = { distance: number; via?: Step };

// Place a parent before its children even when both nodes have the same evidence type.
export function graphLayers(ids: string[], links: readonly Connection[]) {
  const outgoing = new Map(ids.map((id) => [id, [] as string[]]));
  const incoming = new Map(ids.map((id) => [id, 0]));
  const depth = new Map(ids.map((id) => [id, 0]));
  for (const { source, target } of links) {
    outgoing.get(source)!.push(target);
    incoming.set(target, incoming.get(target)! + 1);
  }
  const queue = ids.filter((id) => incoming.get(id) === 0);
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i];
    for (const child of outgoing.get(id)!) {
      depth.set(child, Math.max(depth.get(child)!, depth.get(id)! + 1));
      incoming.set(child, incoming.get(child)! - 1);
      if (incoming.get(child) === 0) queue.push(child);
    }
  }
  // Preserve every record even if contradictory input produces a cycle.
  const grouped = new Map<number, string[]>();
  const isolated: string[] = [];
  const connected = new Set(links.flatMap((edge) => [edge.source, edge.target]));
  for (const id of ids) {
    if (!connected.has(id)) {
      isolated.push(id);
      continue;
    }
    const layer = depth.get(id)!;
    if (!grouped.has(layer)) grouped.set(layer, []);
    grouped.get(layer)!.push(id);
  }
  const positions = new Map<string, { lane: number; row: number }>();
  for (const [lane, group] of grouped) {
    for (const [index, id] of group.entries()) {
      positions.set(id, { lane, row: index - (group.length - 1) / 2 });
    }
  }
  const columns = Math.max(1, Math.ceil(Math.sqrt(isolated.length / 2)));
  const firstRow = grouped.size ? Math.max(...Array.from(grouped.values(), (group) => group.length)) / 2 + 1 : 0;
  isolated.forEach((id, index) => {
    positions.set(id, { lane: index % columns, row: firstRow + Math.floor(index / columns) });
  });
  return positions;
}

function traverse(links: readonly Connection[], start: string, maxDepth: number): Map<string, Visit> {
  const adjacent = new Map<string, Step[]>();
  for (const edge of links) {
    const forward = adjacent.get(edge.source) ?? [];
    forward.push({ from: edge.source, to: edge.target, edgeId: edge.id });
    adjacent.set(edge.source, forward);
    const reverse = adjacent.get(edge.target) ?? [];
    reverse.push({ from: edge.target, to: edge.source, edgeId: edge.id });
    adjacent.set(edge.target, reverse);
  }

  const visited = new Map<string, Visit>([[start, { distance: 0 }]]);
  const queue = [start];
  for (let index = 0; index < queue.length; index++) {
    const id = queue[index];
    const distance = visited.get(id)!.distance;
    if (distance >= maxDepth) continue;
    for (const step of adjacent.get(id) ?? []) {
      if (visited.has(step.to)) continue;
      visited.set(step.to, { distance: distance + 1, via: step });
      queue.push(step.to);
    }
  }
  return visited;
}

export function neighborhood(links: readonly Connection[], start: string, depth: number): Set<string> {
  return new Set(traverse(links, start, depth).keys());
}

export function shortestPath(links: readonly Connection[], start: string, end: string): Step[] | null {
  const visited = traverse(links, start, Infinity);
  if (!visited.has(end)) return null;
  const path: Step[] = [];
  for (let step = visited.get(end)?.via; step; step = visited.get(step.from)?.via) path.push(step);
  return path.reverse();
}
