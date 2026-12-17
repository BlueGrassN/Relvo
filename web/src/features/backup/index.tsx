import { createBackupPlugin } from '../../app/featureRoutes';
import { BackupPage } from './BackupPage';

export const backupPlugin = createBackupPlugin(BackupPage);

export { BackupPage } from './BackupPage';
export * from './api';
export * from './backupLogic';
