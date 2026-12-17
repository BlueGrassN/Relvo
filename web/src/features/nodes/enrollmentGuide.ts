import { createContext, type ComponentType } from 'react';

// Host installation notes can show the local listener. They never receive a token.
export const EnrollmentGuideContext = createContext<{
  Guide: ComponentType<{ listener?: string }>;
} | null>(null);
