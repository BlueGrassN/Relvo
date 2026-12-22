import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors } from '@dnd-kit/core';
import { SortableContext, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { GripVertical } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { reorderSortDraft, type SortOrderItem } from '../status/sortSelection';

interface Props {
  rows: readonly SortOrderItem[];
  labels?: Readonly<Record<string, string>>;
  onChange: (rows: readonly SortOrderItem[]) => void;
}

function Row({ row, index, label, move, change, last }: {
  row: SortOrderItem; index: number; label: string; last: boolean;
  move: (to: number) => void; change: (order: number) => void;
}) {
  const { t } = useTranslation('status');
  const { attributes, listeners, setActivatorNodeRef, setNodeRef, transform, transition, isDragging } =
    useSortable({ id: row.route_id });
  return (
    <li ref={setNodeRef} data-sort-row={row.route_id}
      onKeyDown={e => { if (isDragging && e.key === 'Escape') e.preventDefault(); }} className="flex items-center gap-2 rounded border border-border bg-background px-2 py-1.5"
      style={{ transform: CSS.Transform.toString(transform), transition, position: 'relative', zIndex: isDragging ? 1 : 0 }}>
      <button type="button" ref={setActivatorNodeRef} {...attributes} {...listeners}
        data-sort-grip className="cursor-grab touch-none rounded p-1 text-muted-foreground"
        aria-roledescription={t('batch.fields.sortOrder')} aria-label={t('batch.fields.grip', { label })}>
        <GripVertical size={18} aria-hidden />
      </button>
      <bdi className="min-w-0 flex-1 truncate text-sm">{label}</bdi>
      <input type="number" step="1" required className="rv-field w-20" inputMode="numeric"
        aria-label={t('batch.fields.sortOrder')} value={Number.isFinite(row.sort_order) ? row.sort_order : ''}
        onChange={e => change(e.currentTarget.valueAsNumber)} />
      <button type="button" className="rv-btn text-xs" aria-label={t('batch.fields.moveUp')}
        disabled={!index} onClick={() => move(index - 1)}>↑</button>
      <button type="button" className="rv-btn text-xs" aria-label={t('batch.fields.moveDown')}
        disabled={last} onClick={() => move(index + 1)}>↓</button>
    </li>
  );
}

export function SortRules({ rows, labels, onChange }: Props) {
  const { t } = useTranslation('status');
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 4 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );
  const ids = rows.map(r => r.route_id);
  const position = (id: string | number) => t('batch.fields.position', { position: ids.indexOf(String(id)) + 1, count: ids.length });
  const move = (from: number, to: number) => {
    const next = reorderSortDraft(rows, from, to);
    if (next && next !== rows) onChange(next);
  };
  return <div className="space-y-2">
    <p className="text-xs text-muted-foreground">{t('batch.fields.dragHint')}</p>
    <DndContext sensors={sensors} collisionDetection={closestCenter}
      accessibility={{
        screenReaderInstructions: { draggable: t('batch.fields.dragHint') },
        announcements: {
          onDragStart: ({ active }) => position(active.id),
          onDragOver: ({ over }) => over ? position(over.id) : undefined,
          onDragEnd: ({ over }) => over ? position(over.id) : t('batch.fields.cancelMove'),
          onDragCancel: () => t('batch.fields.cancelMove'),
        },
      }}
      onDragEnd={({ active, over }) => { if (over) move(ids.indexOf(String(active.id)), ids.indexOf(String(over.id))); }}>
      <SortableContext items={ids} strategy={verticalListSortingStrategy}>
        <ul className="space-y-1.5">
          {rows.map((row, index) => (
            <Row key={row.route_id} row={row} index={index} last={index === rows.length - 1}
              label={labels?.[row.route_id] ?? row.route_id} move={target => move(index, target)}
              change={order => onChange(rows.map((item, i) => i === index ? { ...item, sort_order: order } : item))} />
          ))}
        </ul>
      </SortableContext>
    </DndContext>
  </div>;
}
