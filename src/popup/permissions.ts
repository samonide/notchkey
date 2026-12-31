export interface HostPermissionsApi {
  request(perms: { origins?: string[] }): Promise<boolean>;
  contains(perms: { origins?: string[] }): Promise<boolean>;
}

export async function requestHostPermissions(
  permissions: HostPermissionsApi,
  origins: string[],
): Promise<boolean> {
  try {
    const granted = await permissions.request({ origins });
    if (granted) return true;
  } catch {
    // Chrome MV3 throws on permissions.request() for origins in host_permissions.
  }
  try {
    return await permissions.contains({ origins });
  } catch {
    return false;
  }
}
