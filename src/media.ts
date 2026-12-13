// What an uploaded file really is, read from its first bytes. Chat attachments
// are shown in the app (an image, a player), so a file is only ever served as
// the type its bytes prove, never the type its uploader claimed.

export type MediaKind = "image" | "video" | "audio";

/** Types the app shows inline, by kind. */
export const MEDIA_TYPES: Record<MediaKind, string[]> = {
  image: ["image/png", "image/jpeg", "image/gif", "image/webp"],
  video: ["video/mp4", "video/webm"],
  audio: ["audio/mpeg", "audio/ogg", "audio/wav", "audio/webm", "audio/mp4"],
};

/** How many bytes `sniff` needs. */
export const SNIFF_BYTES = 16;

const ascii = (bytes: Buffer, at: number, text: string) => bytes.subarray(at, at + text.length).toString("latin1") === text;

/**
 * The type `bytes` (a file's start) proves. `claimed` decides only between
 * types the bytes cannot tell apart: a WebM or MP4 that holds video or only
 * sound. Null when the bytes are not a type the app shows.
 */
export function sniff(bytes: Buffer, claimed: string): string | null {
  const audio = claimed.startsWith("audio/");
  if (bytes.length >= 8 && bytes[0] === 0x89 && ascii(bytes, 1, "PNG\r\n\u001a\n")) return "image/png";
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
  if (ascii(bytes, 0, "GIF87a") || ascii(bytes, 0, "GIF89a")) return "image/gif";
  if (ascii(bytes, 0, "RIFF") && ascii(bytes, 8, "WEBP")) return "image/webp";
  if (ascii(bytes, 0, "RIFF") && ascii(bytes, 8, "WAVE")) return "audio/wav";
  if (ascii(bytes, 0, "OggS")) return "audio/ogg";
  if (bytes.length >= 4 && bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) return audio ? "audio/webm" : "video/webm";
  if (ascii(bytes, 4, "ftyp")) return audio || ascii(bytes, 8, "M4A ") ? "audio/mp4" : "video/mp4";
  if (ascii(bytes, 0, "ID3") || (bytes.length >= 2 && bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0)) return "audio/mpeg";
  return null;
}

export const kindOf = (type: string): MediaKind | null =>
  (Object.keys(MEDIA_TYPES) as MediaKind[]).find((kind) => MEDIA_TYPES[kind].includes(type)) ?? null;

/** Custom emoji and category icons are small images. */
export const ICON_TYPES = ["image/png", "image/gif", "image/webp", "image/jpeg"];
export const ICON_MAX_BYTES = 256 * 1024;
/** What goes between colons: `:gg:` for an emoji named gg. */
export const EMOJI_NAME = /^[a-z0-9_]{2,32}$/;
