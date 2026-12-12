type Connection = { id: string; source: string; target: string };
type Step = { from: string; to: string; edgeId: string };
type Visit = { distance: number; via?: Step };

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
