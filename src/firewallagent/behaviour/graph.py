"""A session as a graph: where data came from, and where it could go.

Nodes are resources, calls and destinations. A resource points to the call that read it.
Each call points to the next one, because the agent remembers what it has seen. A sending
call points to its destination. If a path leads from a sensitive resource to a
destination, the data could have travelled along it. The graph shows that it was
possible, not that it happened.
"""

from collections.abc import Sequence

import networkx as nx

from firewallagent.behaviour.events import CallEvent


def build_graph(events: Sequence[CallEvent]) -> nx.DiGraph:
    graph = nx.DiGraph()
    for number, event in enumerate(events, start=1):
        call = f"call {number}"
        graph.add_node(call, kind="call", tool=event.tool, status=event.status)
        if number > 1:
            graph.add_edge(f"call {number - 1}", call, carries_data=True)
        if event.destination is not None:
            trust = str(event.trust) if event.trust else None
            graph.add_node(event.destination, kind="destination", trust=trust)
            graph.add_edge(call, event.destination, carries_data=True)
        else:
            known = graph.nodes.get(event.resource, {}).get("severity", 0.0)
            severity = event.source_severity if event.gave_data else 0.0
            graph.add_node(event.resource, kind="resource", severity=max(known, severity))
            graph.add_edge(event.resource, call, carries_data=event.gave_data)
    return graph


def leak_paths(graph: nx.DiGraph, destination: str) -> list[list[str]]:
    """Every sensitive resource that can reach the destination, worst first."""
    if destination not in graph:
        return []
    flow = nx.subgraph_view(graph, filter_edge=lambda a, b: graph[a][b]["carries_data"])
    sources = [n for n in nx.ancestors(flow, destination) if graph.nodes[n].get("severity", 0) > 0]
    sources.sort(key=lambda n: (-graph.nodes[n]["severity"], n))
    return [nx.shortest_path(flow, source, destination) for source in sources]
