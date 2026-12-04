/** A short label for a security notice kind. Unknown kinds stay as stored. */
export function noticeKind(kind: string) {
  switch (kind) {
    case 'vuln':
      return 'Known exploited'
    case 'access':
      return 'Approved access changed'
    case 'host_key':
      return 'Host key changed'
    case 'new_key':
      return 'New SSH key'
    case 'new_port':
      return 'New socket'
    case 'risky_service':
      return 'Risky service open'
    case 'risky_container':
      return 'Container can reach the host'
    case 'unknown_login':
      return 'SSH login to check'
    case 'startup_item':
      return 'Startup file changed'
    case 'defence':
      return 'Defence not working'
    default:
      return kind
  }
}
