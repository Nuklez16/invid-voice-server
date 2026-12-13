// The Windows tray icons, drawn at package time from the panel's brand mark
// (panel/src/logo.svg) so the repository holds no binary images. Each icon is
// the mark with a status dot in the corner: green running, amber starting,
// grey stopped. Output is a multi-size .ico: 16 to 64 px as 32-bit bitmaps
// (which every Windows API reads), 256 px as PNG.
//
//   node packaging/icons.ts <dir>   writes the icons there (and PNG previews)
//
// The SVG reader is just enough for that file: <path> elements with M L H V C
// S Q T A Z commands, fill, fill-rule and a round-joined stroke.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32, deflateSync } from "node:zlib";

type Point = [number, number];
interface Shape {
  fill: [number, number, number];
  evenOdd: boolean;
  stroke: number;
  /** Closed polygons, in SVG units. */
  rings: Point[][];
}

export const STATUS_COLOURS = {
  running: [0x23, 0xa5, 0x5a],
  starting: [0xf0, 0xb2, 0x32],
  stopped: [0x80, 0x84, 0x8e],
} as const;
export type IconStatus = keyof typeof STATUS_COLOURS;
const SIZES = [16, 20, 24, 32, 40, 48, 64, 256];

function hex(colour: string): [number, number, number] {
  let value = colour.replace("#", "");
  if (value.length === 3) value = [...value].map((digit) => digit + digit).join("");
  return [0, 2, 4].map((at) => parseInt(value.slice(at, at + 2), 16)) as [number, number, number];
}

/** Turns path data into polygons; curves become short straight pieces. */
export function flattenPath(d: string, steps = 24): Point[][] {
  let at = 0;
  const space = () => {
    while (at < d.length && /[\s,]/.test(d[at])) at += 1;
  };
  const number = (): number => {
    space();
    const match = /^[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?/.exec(d.slice(at));
    if (!match) throw new Error(`Bad path data at ${at}: ${d.slice(at, at + 12)}`);
    at += match[0].length;
    return Number(match[0]);
  };
  const flag = (): boolean => {
    space();
    const char = d[at];
    if (char !== "0" && char !== "1") throw new Error(`Bad arc flag at ${at}`);
    at += 1;
    return char === "1";
  };

  const rings: Point[][] = [];
  let ring: Point[] = [];
  let x = 0, y = 0, startX = 0, startY = 0;
  let lastControl: Point | null = null;
  let lastCommand = "";
  const line = (nx: number, ny: number) => {
    x = nx;
    y = ny;
    ring.push([x, y]);
  };
  const close = () => {
    if (ring.length > 2) rings.push(ring);
    ring = [];
  };
  const cubic = (c1: Point, c2: Point, end: Point) => {
    const [x0, y0] = [x, y];
    for (let step = 1; step <= steps; step += 1) {
      const t = step / steps, u = 1 - t;
      ring.push([
        u * u * u * x0 + 3 * u * u * t * c1[0] + 3 * u * t * t * c2[0] + t * t * t * end[0],
        u * u * u * y0 + 3 * u * u * t * c1[1] + 3 * u * t * t * c2[1] + t * t * t * end[1],
      ]);
    }
    [x, y] = end;
  };
  const quadratic = (c: Point, end: Point) => {
    cubic([x + (2 / 3) * (c[0] - x), y + (2 / 3) * (c[1] - y)], [end[0] + (2 / 3) * (c[0] - end[0]), end[1] + (2 / 3) * (c[1] - end[1])], end);
  };
  // SVG 1.1 appendix F.6.5: endpoint to centre parameterisation.
  const arc = (rx: number, ry: number, rotation: number, large: boolean, sweep: boolean, end: Point) => {
    const [x0, y0] = [x, y];
    if (rx === 0 || ry === 0 || (x0 === end[0] && y0 === end[1])) return line(end[0], end[1]);
    rx = Math.abs(rx);
    ry = Math.abs(ry);
    const phi = (rotation * Math.PI) / 180, cos = Math.cos(phi), sin = Math.sin(phi);
    const dx = (x0 - end[0]) / 2, dy = (y0 - end[1]) / 2;
    const x1 = cos * dx + sin * dy, y1 = -sin * dx + cos * dy;
    const scale = (x1 * x1) / (rx * rx) + (y1 * y1) / (ry * ry);
    if (scale > 1) {
      rx *= Math.sqrt(scale);
      ry *= Math.sqrt(scale);
    }
    const sign = large === sweep ? -1 : 1;
    const top = rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1;
    const factor = sign * Math.sqrt(Math.max(0, top / (rx * rx * y1 * y1 + ry * ry * x1 * x1)));
    const cx1 = (factor * rx * y1) / ry, cy1 = (-factor * ry * x1) / rx;
    const cx = cos * cx1 - sin * cy1 + (x0 + end[0]) / 2, cy = sin * cx1 + cos * cy1 + (y0 + end[1]) / 2;
    const angle = (ux: number, uy: number, vx: number, vy: number) => Math.atan2(ux * vy - uy * vx, ux * vx + uy * vy);
    const theta = angle(1, 0, (x1 - cx1) / rx, (y1 - cy1) / ry);
    let delta = angle((x1 - cx1) / rx, (y1 - cy1) / ry, (-x1 - cx1) / rx, (-y1 - cy1) / ry);
    if (!sweep && delta > 0) delta -= 2 * Math.PI;
    if (sweep && delta < 0) delta += 2 * Math.PI;
    for (let step = 1; step <= steps; step += 1) {
      const t = theta + (delta * step) / steps;
      ring.push([cx + rx * Math.cos(t) * cos - ry * Math.sin(t) * sin, cy + rx * Math.cos(t) * sin + ry * Math.sin(t) * cos]);
    }
    [x, y] = end;
  };

  while (true) {
    space();
    if (at >= d.length) break;
    let command = d[at];
    if (/[A-Za-z]/.test(command)) at += 1;
    // Further numbers repeat the last command (after M, as L).
    else if (lastCommand && lastCommand.toUpperCase() !== "Z") command = lastCommand.toUpperCase() === "M" ? (lastCommand === "m" ? "l" : "L") : lastCommand;
    else throw new Error(`Path data must start with a command, at ${at}`);
    const relative = command === command.toLowerCase();
    const ox = relative ? x : 0, oy = relative ? y : 0;
    const upper = command.toUpperCase();
    let control: Point | null = null;
    if (upper === "M") {
      close();
      const nx = ox + number(), ny = oy + number();
      x = startX = nx;
      y = startY = ny;
      ring = [[x, y]];
    } else if (upper === "L") line(ox + number(), oy + number());
    else if (upper === "H") line(ox + number(), y);
    else if (upper === "V") line(x, oy + number());
    else if (upper === "C") {
      const c1: Point = [ox + number(), oy + number()], c2: Point = [ox + number(), oy + number()];
      cubic(c1, c2, [ox + number(), oy + number()]);
      control = c2;
    } else if (upper === "S") {
      const c1: Point = lastControl && /[CS]/i.test(lastCommand) ? [2 * x - lastControl[0], 2 * y - lastControl[1]] : [x, y];
      const c2: Point = [ox + number(), oy + number()];
      cubic(c1, c2, [ox + number(), oy + number()]);
      control = c2;
    } else if (upper === "Q") {
      const c: Point = [ox + number(), oy + number()];
      quadratic(c, [ox + number(), oy + number()]);
      control = c;
    } else if (upper === "T") {
      const c: Point = lastControl && /[QT]/i.test(lastCommand) ? [2 * x - lastControl[0], 2 * y - lastControl[1]] : [x, y];
      quadratic(c, [ox + number(), oy + number()]);
      control = c;
    } else if (upper === "A") {
      const rx = number(), ry = number(), rotation = number(), large = flag(), sweep = flag();
      arc(rx, ry, rotation, large, sweep, [ox + number(), oy + number()]);
    } else if (upper === "Z") {
      x = startX;
      y = startY;
      close();
      ring = [[x, y]];
    } else throw new Error(`Unsupported path command ${command}`);
    lastControl = control;
    lastCommand = command;
  }
  close();
  return rings;
}

export function readSvg(svg: string): { viewBox: [number, number, number, number]; shapes: Shape[] } {
  const box = /viewBox="([^"]+)"/.exec(svg)?.[1].trim().split(/[\s,]+/).map(Number);
  if (!box || box.length !== 4) throw new Error("The SVG has no viewBox");
  const shapes: Shape[] = [];
  for (const [element] of svg.matchAll(/<path\b[^>]*>/g)) {
    const attribute = (name: string) => new RegExp(`\\s${name}="([^"]*)"`).exec(element)?.[1];
    const d = attribute("d");
    if (!d) continue;
    shapes.push({
      fill: hex(attribute("fill") ?? "#000"),
      evenOdd: attribute("fill-rule") === "evenodd",
      stroke: attribute("stroke") ? Number(attribute("stroke-width") ?? 1) : 0,
      rings: flattenPath(d),
    });
  }
  return { viewBox: box as [number, number, number, number], shapes };
}

/** A coverage mask (0 or 1 per pixel) of polygons filled by a rule. */
function fillMask(rings: Point[][], width: number, height: number, evenOdd: boolean): Uint8Array {
  const mask = new Uint8Array(width * height);
  const edges: [number, number, number, number][] = [];
  for (const ring of rings) {
    for (let index = 0; index < ring.length; index += 1) {
      const [ax, ay] = ring[index], [bx, by] = ring[(index + 1) % ring.length];
      if (ay !== by) edges.push([ax, ay, bx, by]);
    }
  }
  const crossings: [number, number][] = [];
  for (let row = 0; row < height; row += 1) {
    const sy = row + 0.5;
    crossings.length = 0;
    for (const [ax, ay, bx, by] of edges) {
      if ((sy >= ay && sy < by) || (sy >= by && sy < ay)) crossings.push([ax + ((sy - ay) / (by - ay)) * (bx - ax), by > ay ? 1 : -1]);
    }
    crossings.sort((a, b) => a[0] - b[0]);
    let winding = 0;
    for (let index = 0; index < crossings.length - 1; index += 1) {
      winding += crossings[index][1];
      const inside = evenOdd ? (index + 1) % 2 === 1 : winding !== 0;
      if (!inside) continue;
      const from = Math.max(0, Math.ceil(crossings[index][0] - 0.5)), to = Math.min(width, Math.ceil(crossings[index + 1][0] - 0.5));
      mask.fill(1, row * width + from, row * width + Math.max(from, to));
    }
  }
  return mask;
}

/** Adds a stroke of the given width along the polygons' edges (round joins and caps). */
function strokeMask(mask: Uint8Array, rings: Point[][], width: number, height: number, strokeWidth: number): void {
  const half = strokeWidth / 2;
  for (const ring of rings) {
    for (let index = 0; index < ring.length; index += 1) {
      const [ax, ay] = ring[index], [bx, by] = ring[(index + 1) % ring.length];
      const dx = bx - ax, dy = by - ay, length = dx * dx + dy * dy;
      const left = Math.max(0, Math.floor(Math.min(ax, bx) - half)), right = Math.min(width - 1, Math.ceil(Math.max(ax, bx) + half));
      const top = Math.max(0, Math.floor(Math.min(ay, by) - half)), bottom = Math.min(height - 1, Math.ceil(Math.max(ay, by) + half));
      for (let row = top; row <= bottom; row += 1) {
        for (let column = left; column <= right; column += 1) {
          const px = column + 0.5, py = row + 0.5;
          const t = length ? Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / length)) : 0;
          const ex = ax + t * dx - px, ey = ay + t * dy - py;
          if (ex * ex + ey * ey <= half * half) mask[row * width + column] = 1;
        }
      }
    }
  }
}

/** The icon at one size as straight-alpha RGBA. */
export function drawIcon(svg: string, size: number, status: IconStatus): Buffer {
  const { viewBox: [minX, minY, boxWidth, boxHeight], shapes } = readSvg(svg);
  const factor = Math.max(4, Math.round(512 / size));
  const big = size * factor;
  const margin = big * 0.02;
  const scale = (big - 2 * margin) / Math.max(boxWidth, boxHeight);
  const offsetX = margin + ((big - 2 * margin) - boxWidth * scale) / 2, offsetY = margin + ((big - 2 * margin) - boxHeight * scale) / 2;
  const toPixels = (rings: Point[][]) => rings.map((ring) => ring.map(([px, py]): Point => [offsetX + (px - minX) * scale, offsetY + (py - minY) * scale]));

  // Premultiplied colour, painted shape by shape.
  const canvas = new Float32Array(big * big * 4);
  const paint = (mask: Uint8Array, [r, g, b]: readonly number[]) => {
    for (let index = 0; index < mask.length; index += 1) {
      if (!mask[index]) continue;
      canvas.set([r / 255, g / 255, b / 255, 1], index * 4);
    }
  };
  for (const shape of shapes) {
    const rings = toPixels(shape.rings);
    const mask = fillMask(rings, big, big, shape.evenOdd);
    if (shape.stroke) strokeMask(mask, rings, big, big, shape.stroke * scale);
    paint(mask, shape.fill);
  }

  // The status dot, bottom right, with a transparent ring cut around it so it
  // reads against the mark at 16 px.
  const radius = big * (size <= 32 ? 0.23 : 0.2), ring = big * 0.06;
  const centre = big - radius - big * 0.01;
  for (let row = 0; row < big; row += 1) {
    for (let column = 0; column < big; column += 1) {
      const distance = Math.hypot(column + 0.5 - centre, row + 0.5 - centre);
      const index = (row * big + column) * 4;
      if (distance <= radius) canvas.set([...STATUS_COLOURS[status].map((value) => value / 255), 1], index);
      else if (distance <= radius + ring) canvas.fill(0, index, index + 4);
    }
  }

  const out = Buffer.alloc(size * size * 4);
  const samples = factor * factor;
  for (let row = 0; row < size; row += 1) {
    for (let column = 0; column < size; column += 1) {
      let r = 0, g = 0, b = 0, a = 0;
      for (let sy = 0; sy < factor; sy += 1) {
        let index = ((row * factor + sy) * big + column * factor) * 4;
        for (let sx = 0; sx < factor; sx += 1, index += 4) {
          r += canvas[index];
          g += canvas[index + 1];
          b += canvas[index + 2];
          a += canvas[index + 3];
        }
      }
      const at = (row * size + column) * 4;
      const alpha = a / samples;
      out[at] = alpha ? Math.round((r / a) * 255) : 0;
      out[at + 1] = alpha ? Math.round((g / a) * 255) : 0;
      out[at + 2] = alpha ? Math.round((b / a) * 255) : 0;
      out[at + 3] = Math.round(alpha * 255);
    }
  }
  return out;
}

export function encodePng(rgba: Buffer, width: number, height: number): Buffer {
  const chunk = (type: string, data: Buffer) => {
    const head = Buffer.alloc(8);
    head.writeUInt32BE(data.length, 0);
    head.write(type, 4, "ascii");
    const sum = Buffer.alloc(4);
    sum.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
    return Buffer.concat([head, data, sum]);
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header.set([8, 6, 0, 0, 0], 8); // 8-bit RGBA, no interlace
  const rows = Buffer.alloc((width * 4 + 1) * height);
  for (let row = 0; row < height; row += 1) rgba.copy(rows, row * (width * 4 + 1) + 1, row * width * 4, (row + 1) * width * 4);
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", header), chunk("IDAT", deflateSync(rows, { level: 9 })), chunk("IEND", Buffer.alloc(0))]);
}

/** A 32-bit icon bitmap: BITMAPINFOHEADER, bottom-up BGRA, then the 1-bit AND mask. */
function encodeIconBitmap(rgba: Buffer, size: number): Buffer {
  const header = Buffer.alloc(40);
  const maskStride = Math.ceil(size / 32) * 4;
  header.writeUInt32LE(40, 0);
  header.writeInt32LE(size, 4);
  header.writeInt32LE(size * 2, 8); // colour and mask together
  header.writeUInt16LE(1, 12);
  header.writeUInt16LE(32, 14);
  header.writeUInt32LE(size * size * 4 + maskStride * size, 20);
  const pixels = Buffer.alloc(size * size * 4);
  const mask = Buffer.alloc(maskStride * size);
  for (let row = 0; row < size; row += 1) {
    const from = (size - 1 - row) * size * 4;
    for (let column = 0; column < size; column += 1) {
      const at = from + column * 4, to = (row * size + column) * 4;
      pixels[to] = rgba[at + 2];
      pixels[to + 1] = rgba[at + 1];
      pixels[to + 2] = rgba[at];
      pixels[to + 3] = rgba[at + 3];
      if (rgba[at + 3] === 0) mask[row * maskStride + (column >> 3)] |= 0x80 >> (column & 7);
    }
  }
  return Buffer.concat([header, pixels, mask]);
}

/** An .ico holding each image; 256 px and larger are stored as PNG. */
export function encodeIco(images: { size: number; rgba: Buffer }[]): Buffer {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(images.length, 4);
  const directory: Buffer[] = [];
  const bodies: Buffer[] = [];
  let offset = 6 + 16 * images.length;
  for (const { size, rgba } of images) {
    const body = size >= 256 ? encodePng(rgba, size, size) : encodeIconBitmap(rgba, size);
    const entry = Buffer.alloc(16);
    entry[0] = size >= 256 ? 0 : size;
    entry[1] = size >= 256 ? 0 : size;
    entry.writeUInt16LE(1, 4);
    entry.writeUInt16LE(32, 6);
    entry.writeUInt32LE(body.length, 8);
    entry.writeUInt32LE(offset, 12);
    offset += body.length;
    directory.push(entry);
    bodies.push(body);
  }
  return Buffer.concat([header, ...directory, ...bodies]);
}

export function trayIcon(svg: string, status: IconStatus): Buffer {
  return encodeIco(SIZES.map((size) => ({ size, rgba: drawIcon(svg, size, status) })));
}

/** Writes server-running.ico, server-starting.ico and server-stopped.ico. */
export function writeTrayIcons(svgFile: string, dir: string, previews = false): void {
  const svg = readFileSync(svgFile, "utf8");
  mkdirSync(dir, { recursive: true });
  for (const status of Object.keys(STATUS_COLOURS) as IconStatus[]) {
    writeFileSync(join(dir, `server-${status}.ico`), trayIcon(svg, status));
    if (previews) for (const size of [16, 32, 256]) writeFileSync(join(dir, `server-${status}-${size}.png`), encodePng(drawIcon(svg, size, status), size, size));
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dir = process.argv[2];
  if (!dir) throw new Error("Usage: node packaging/icons.ts <output dir>");
  writeTrayIcons(join(fileURLToPath(new URL("..", import.meta.url)), "panel", "src", "logo.svg"), dir, true);
  console.log(`Tray icons and previews are in ${dir}`);
}
