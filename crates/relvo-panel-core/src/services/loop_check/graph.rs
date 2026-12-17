//! Generic directed-graph cycle check over `(from_node, to_node)`
//! edges for compiled routes. Deterministic: nodes and
//! neighbours are visited in first-seen edge order. Iterative
//! three-colour DFS — no recursion-depth limit on graph size.

use std::collections::HashMap;

use uuid::Uuid;

use super::{LoopError, LoopVertex};

const WHITE: u8 = 0;
const GRAY: u8 = 1;
const BLACK: u8 = 2;

fn vertex(node_id: Uuid) -> LoopVertex {
    LoopVertex {
        node_id,
        endpoint: String::new(),
    }
}

/// Reject self-edges (`A -> A` as [`LoopError::SelfLoop`]) and any
/// directed cycle (`A -> B -> A` as [`LoopError::Cycle`] with the
/// cycle's nodes in path order). Disjoint chains, diamonds, and
/// converging DAGs are accepted. Runs in O(V + E).
pub fn check_directed_edges(edges: &[(Uuid, Uuid)]) -> Result<(), LoopError> {
    let mut nodes: Vec<Uuid> = Vec::new();
    let mut index: HashMap<Uuid, usize> = HashMap::new();
    let node_index = |node: Uuid, nodes: &mut Vec<Uuid>, index: &mut HashMap<Uuid, usize>| {
        if let Some(&i) = index.get(&node) {
            i
        } else {
            let i = nodes.len();
            nodes.push(node);
            index.insert(node, i);
            i
        }
    };
    // Adjacency in first-seen order; self-edges are cycles of length 1.
    let mut adjacency: Vec<Vec<usize>> = Vec::new();
    for &(from, to) in edges {
        let from_i = node_index(from, &mut nodes, &mut index);
        let to_i = node_index(to, &mut nodes, &mut index);
        if from_i == to_i {
            return Err(LoopError::SelfLoop(vertex(from)));
        }
        while adjacency.len() <= from_i.max(to_i) {
            adjacency.push(Vec::new());
        }
        adjacency[from_i].push(to_i);
    }
    while adjacency.len() < nodes.len() {
        adjacency.push(Vec::new());
    }

    let mut colour = vec![WHITE; nodes.len()];
    for start in 0..nodes.len() {
        if colour[start] != WHITE {
            continue;
        }
        // Stack frames: (node, next neighbour position). `path` mirrors
        // the stack's nodes, in order, for cycle reporting.
        let mut path: Vec<usize> = vec![start];
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        colour[start] = GRAY;
        while let Some(&(node, pos)) = stack.last() {
            if pos < adjacency[node].len() {
                if let Some(frame) = stack.last_mut() {
                    frame.1 += 1;
                }
                let next = adjacency[node][pos];
                match colour[next] {
                    GRAY => {
                        let cycle: Vec<LoopVertex> = match path.iter().position(|&n| n == next) {
                            Some(at) => path[at..].iter().map(|&n| vertex(nodes[n])).collect(),
                            None => path.iter().map(|&n| vertex(nodes[n])).collect(),
                        };
                        return Err(LoopError::Cycle(cycle));
                    }
                    WHITE => {
                        colour[next] = GRAY;
                        path.push(next);
                        stack.push((next, 0));
                    }
                    _ => {}
                }
            } else {
                colour[node] = BLACK;
                stack.pop();
                path.pop();
            }
        }
    }
    Ok(())
}
