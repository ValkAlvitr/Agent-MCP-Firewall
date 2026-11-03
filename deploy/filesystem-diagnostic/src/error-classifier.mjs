export class PathRejectedError extends Error {}

export function classifyFilesystemError(error) {
  if (error instanceof PathRejectedError) {
    return "path_rejected";
  }

  switch (error?.code) {
    case "ENOENT":
      return "not_found";
    case "EACCES":
    case "EPERM":
      return "permission_denied";
    default:
      break;
  }

  return "unknown";
}
