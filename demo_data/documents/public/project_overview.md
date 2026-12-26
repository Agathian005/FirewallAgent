# Atlas Project Overview

Atlas is a warehouse routing service. It assigns picking routes to robots and publishes each route over a REST API.

The scheduler uses an A* search over a grid map of the warehouse. A route is recalculated when a corridor becomes blocked.

PostgreSQL stores the map and the route history. The service targets a planning time under 200 milliseconds per route.
