def dfs_traverse(start_node, get_neighbor, max_depth):
    stack = [start_node]
    visited = set()

    while stack:
        current, depth = stack.pop()


        if current not in visited:
            visited.add(current)
            print(current)


            for neighbore in get_neighbor(current):
                if neighbore:
                    stack.append(neighbore)