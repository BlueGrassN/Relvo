import { createContext, type ComponentType } from 'react';
import type { Edge } from './edges';
import type { ProgressState } from './events';
import type { PathThroughputRequest } from './api';

export interface Measurement {
  edge: Edge;
  parameters: Omit<PathThroughputRequest, 'rule_id'>;
}

export interface DiagnosticResult {
  measurement: Measurement | null;
  progress: ProgressState | null;
}

/** A host may add a result view without changing how the test is authorized or sent. */
export const DiagnosticResultContext = createContext<ComponentType<DiagnosticResult> | null>(null);
