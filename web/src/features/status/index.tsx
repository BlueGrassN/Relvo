import { createStatusPlugin } from '../../app/featureRoutes';
import { StatusPage } from './StatusPage';

export const statusPlugin = createStatusPlugin(StatusPage);

export { StatusPage } from './StatusPage';
export { AnnouncementEditor } from './AnnouncementEditor';
export * from './statusApi';
export * from './useStatus';
