import { formatHostPort, isValidHostname, isValidIpv4, isValidIpv6 } from '../routes/routeForm';
import type { ImportContextInput, ImportPreviewOutcome, PreviewRow, RouteCreateRequest } from './api';
import { isDirectTemplate, type ImportFormatId } from './importLogic';

/** Prove source order against the unfiltered preview and the exact array being submitted. */
export function submissionPreviewIndices(
  outcome: ImportPreviewOutcome,
  format: ImportFormatId,
  submitted: readonly RouteCreateRequest[],
): readonly number[] | null {
  const { rows, report } = outcome;
  if (outcome.format !== format || report?.format !== format
    || !Array.isArray(rows) || !Array.isArray(report.items) || !Array.isArray(submitted)
    || rows.length !== report.total || report.items.length !== rows.length
    || report.accepted !== submitted.length || report.rejected !== rows.length - submitted.length) return null;

  const indices: number[] = [];
  const acceptedRefs = new Set<string>();
  for (let index = 0; index < rows.length; index++) {
    const row = rows[index];
    const source = report.items[index];
    if (!row || !source || row.index !== index || source.index !== index
      || typeof row.ok !== 'boolean' || source.ok !== row.ok) return null;
    if (!row.ok) continue;

    const route = submitted[indices.length];
    const ref = row.external_ref;
    const metadata = route?.metadata;
    // The importer sanitizes/truncates refs. Require both unique accepted refs and source metadata.
    if (row.error != null || source.error != null
      || typeof ref !== 'string' || ref.trim() === '' || acceptedRefs.has(ref)
      || source.external_ref !== ref || route?.external_ref !== ref
      || !metadata || typeof metadata !== 'object' || Array.isArray(metadata)
      || !('source_format' in metadata) || metadata.source_format !== format
      || !('source_index' in metadata) || metadata.source_index !== index) return null;
    acceptedRefs.add(ref);
    indices.push(index);
  }
  return indices.length === submitted.length ? indices : null;
}

function displayHost(value: unknown, kind: 'ip' | 'target'): string | null {
  if (typeof value !== 'string' || /\s/.test(value)) return null;
  const bracketed = value.startsWith('[') && value.endsWith(']');
  const host = bracketed ? value.slice(1, -1) : value;
  const ipv6 = bracketed || host.includes(':');
  if (!ipv6 && kind === 'target' && !isValidIpv4(host)) return isValidHostname(host) ? host : null;
  // Imported IP literals have decimal IPv4 octets, including any dotted IPv6 tail.
  if (host.includes('.')) {
    const tail = host.slice(host.lastIndexOf(':') + 1);
    if (!tail || /(^|\.)0\d/.test(tail)) return null;
  }
  return (ipv6 ? isValidIpv6(host) : isValidIpv4(host)) ? host : null;
}

/** Reject stale previews from servers that accepted direct UDP hostnames. */
export function invalidDirectUdp(items: readonly RouteCreateRequest[]): boolean {
  return items.some(route => (route.protocol === 'udp' || route.protocol === 'tcp_udp')
    && !route.hops?.length && (!route.targets?.length || route.targets.some(target =>
      !target?.host || displayHost(target.host, 'ip') !== target.host)));
}

function validPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

/** Verify the server projection before offering a direct-only confirmation. Never inspect source text. */
export function consistentTemplatePreview(
  outcome: ImportPreviewOutcome,
  format: ImportFormatId,
  context: ImportContextInput,
): boolean {
  const { rows, items, report } = outcome;
  // All supported importers return direct drafts. Do not replay a server
  // assignment, alternate path or hidden credential in a batch request.
  if (items.some(route => !Array.isArray(route.hops) || route.hops.length !== 0)) return false;
  const warning = report.warnings?.find((entry) => entry.code === 'direct_template');
  if (!isDirectTemplate(format)) {
    return !warning && !isDirectTemplate(outcome.format) && !isDirectTemplate(report.format);
  }
  const indices = submissionPreviewIndices(outcome, format, items);
  if (!indices || warning?.field !== 'format') return false;
  return indices.every((index, position) => {
    const row = rows[index];
    const route = items[position];
    const port = route.listen_port_start;
    const target = route.targets?.[0];
    return route.workspace_id.toLowerCase() === context.workspace_id.toLowerCase()
      && route.ingress_group_id?.toLowerCase() === context.ingress_group_id?.toLowerCase()
      && route.pinned_ingress_node_id?.toLowerCase() === context.pinned_ingress_node_id?.toLowerCase()
      && (format === 'aurora'
        ? outcome.report.total === 1 && ['tcp', 'udp', 'tcp_udp'].includes(route.protocol)
        : route.protocol === context.default_protocol)
      && row.protocol === route.protocol
      && route.direction === 'forward'
      && route.listen_ip_override == null && route.egress_bind_ip_override == null
      && route.matcher_type === 'port' && route.port_map_mode === 'one_to_one'
      && validPort(port) && route.listen_port_end === port && route.matcher_value === String(port)
      && row.listen === route.matcher_value && row.remark === route.remark
      && Array.isArray(route.targets) && route.targets.length === 1 && target != null
      && validPort(target.port) && target.port !== 25 && (context.allow_private_lan || !target.allow_private_lan)
      && Array.isArray(row.targets) && row.targets.length === 1
      && row.targets[0] === formatHostPort(target.host, target.port);
  });
}

function displayListen(label: string | undefined, route: RouteCreateRequest): string | undefined {
  const host = displayHost(route.listen_ip_override, 'ip');
  const { listen_port_start: start, listen_port_end: end } = route;
  if (!host || !validPort(start) || !validPort(end) || end < start) return label;
  const suffix = end > start ? `-${end}` : '';
  // Only decorate the server's plain port/range projection, never a matcher or a custom label.
  return label === `${start}${suffix}` ? formatHostPort(host, start) + suffix : label;
}

function displayTargets(labels: string[], targets: RouteCreateRequest['targets']): string[] {
  if (!Array.isArray(targets) || targets.length !== labels.length) return labels;
  const result: string[] = [];
  for (const [index, label] of labels.entries()) {
    const target = targets[index];
    if (!target || !validPort(target.port)) return labels;
    const host = displayHost(target.host, 'target');
    if (!host) return labels;
    const formatted = formatHostPort(host, target.port);
    if (label !== `${host}:${target.port}` && label !== formatted) return labels;
    result.push(formatted);
  }
  return result;
}

/** Derive display labels before filtering; neither the wire rows nor the submitted DTOs are edited. */
export function previewDisplayRows(outcome: ImportPreviewOutcome, format: ImportFormatId): readonly PreviewRow[] {
  try {
    const items = outcome.items;
    const indices = submissionPreviewIndices(outcome, format, items);
    if (!indices?.length) return outcome.rows;
    const rows: PreviewRow[] = outcome.rows.slice();
    for (const [position, index] of indices.entries()) {
      const row = rows[index];
      const route = items[position];
      rows[index] = {
        ...row,
        listen: displayListen(row.listen, route),
        targets: displayTargets(row.targets, route.targets),
        ...(format === 'generic_csv' || format === 'generic_json' ? {
          limits: {
            up: route.bandwidth_up_bps, down: route.bandwidth_down_bps,
            traffic: route.traffic_limit_bytes, expires: route.expires_at,
          },
        } : {}),
      };
    }
    return rows;
  } catch {
    // Unreadable proof or endpoint fields must not break the original server preview.
    return outcome.rows;
  }
}
