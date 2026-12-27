"""Deterministic Yen enumeration with nonnegative shortest-path distances."""
from heapq import heappop, heappush
from itertools import pairwise
import math


def shortest(adjacency, weight, source, target, prefix=(), excluded_nodes=frozenset(),
             excluded_edges=frozenset()):
    initial = prefix + (source,)
    initial_cost = sum(weight[edge] for edge in pairwise(initial))
    queue = [(initial_cost, initial)]
    visited = set()
    while queue:
        distance, path = heappop(queue)
        node = path[-1]
        if node in visited:
            continue
        if node == target:
            return distance, path
        visited.add(node)
        for neighbor in adjacency.get(node, ()):
            edge = node, neighbor
            if neighbor not in visited and neighbor not in excluded_nodes and edge not in excluded_edges:
                heappush(queue, (distance + weight[edge], path + (neighbor,)))
    return None


def yen(adjacency, weight, source, target, k):
    first = shortest(adjacency, weight, source, target)
    if first is None:
        return ()
    selected = [first]
    queued = {first[1]}
    candidates = []
    while len(selected) < k:
        _, previous = selected[-1]
        for index in range(len(previous) - 1):
            # The accepted successor is excluded. A sole arc leaves no spur.
            if len(adjacency[previous[index]]) == 1:
                continue
            prefix = previous[:index + 1]
            exclusions = {(path[index], path[index + 1]) for _, path in selected
                          if len(path) > index + 1 and path[:index + 1] == prefix}
            alternate = shortest(adjacency, weight, prefix[-1], target, prefix[:-1],
                                 frozenset(prefix[:-1]), exclusions)
            if alternate is not None and alternate[1] not in queued:
                queued.add(alternate[1])
                heappush(candidates, alternate)
        if not candidates:
            break
        selected.append(heappop(candidates))
    return tuple((path, math.exp(-distance)) for distance, path in selected)


def noisy_or(paths):
    probabilities = [probability for _, probability in paths]
    if 1.0 in probabilities:
        return 1.0
    return -math.expm1(math.fsum(math.log1p(-p) for p in probabilities)) if probabilities else 0.0
