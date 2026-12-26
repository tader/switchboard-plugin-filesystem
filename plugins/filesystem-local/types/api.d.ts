// Types shared between Switchboard and its plugins.
//
// Plugins only need `import type` from this file, which is erased at runtime, so a
// plugin installed from any repository can use these types without depending on Switchboard.

export interface ContractRequirement {
  packageId: string;
  id: string;
  major: number;
  range: string;
  digests: string[];
}

export interface PluginManifest {
  kind?: 'contract';
  /** Data-only contract requirements, separate from executable dependencies. */
  contractDependencies?: ContractRequirement[];
  /** Declare the release that replaces a legacy global write setting. Used for
   * pre-update advice and a persisted admin notice; never confers a grant. */
  connectionPolicyUpgrade?: { version: string; legacySetting: string; serviceId: string };
  id: string;
  name: string;
  version: string;
  description?: string;
  /** Entry module relative to the plugin directory. Defaults to index.ts, then index.js. */
  main?: string;
  /** Ids of plugins whose exports this plugin uses via ctx.require(). */
  dependencies?: string[];
  /** Optional npm semver ranges, keyed by an id declared in dependencies. */
  dependencyVersions?: Record<string, string>;
  /** Instance-wide settings configured by an administrator (e.g. an OAuth client). */
  settings?: Field[];
  /** Icon file relative to the plugin directory (svg/png). */
  icon?: string;
}

export interface Field {
  key: string;
  label: string;
  type?: 'text' | 'secret' | 'url' | 'textarea' | 'select' | 'boolean' | 'credential-source' | 'folder';
  description?: string;
  placeholder?: string;
  required?: boolean;
  default?: string | boolean;
  /** Compatible format for a credential-source picker. */
  credentialFormat?: string;
  options?: { value: string; label: string }[];
  /** Shown under "Advanced" in forms. */
  advanced?: boolean;
}

export interface Logger {
  info(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  error(...args: unknown[]): void;
}

export interface PluginContext {
  manifest: PluginManifest;
  /** Values of the manifest's `settings`, as configured by an administrator. */
  settings: Record<string, any>;
  /** Exports of a plugin listed in `dependencies`. */
  require<T = any>(pluginId: string): T;
  log: Logger;
  /** Public base URL of Switchboard, without trailing slash. */
  publicUrl: string;
  /** The single OAuth redirect URI of Switchboard. Register this at providers. */
  callbackUrl: string;
  /** Absolute path of the plugin's directory. */
  dir: string;
  /** Persistent directory for this plugin's own files. */
  dataDir: string;
  /** True when this instance has a peer connection configured. */
  peer: boolean;
  /** Optional for compatibility with older Switchboard instances. */
  capabilities?: { deviceQr?: boolean; deviceUpdates?: boolean; deviceBrowser?: boolean; browserProfiles?: boolean; freshLocalBrowserProfiles?: boolean; ownerBootstrapPreflight?: boolean; dedicatedWebSocketCommands?: boolean };
  /** Backend-only authentication browser access, scoped to this plugin’s connections. */
  browserProfiles?: { forConnection(connection: Connection): AuthenticationProfile };
  /** Backend-only live reader scoped to this plugin's declared local services.
   * Capture the ID and revision from the trusted auth-hook Connection, never client input.
   * Recheck immediately before each mutation dispatch; false includes stale/unavailable. */
  connectionPolicies?: {
    /** Validate a captured ticket binding even for previews on disabled connections. */
    isCurrent(serviceId: string, connectionId: string, bindingRevision: string): boolean;
    isEnabled(serviceId: string, connectionId: string, bindingRevision: string, key: string): boolean;
  };
  /** Core MCP OAuth discovery and encrypted connect-flow integration. */
  mcp: { oauth(): AuthMethod };
  /** Backend-only, bound to the acting user and consumer source selection. */
  credentials?: { obtain(ref: string, options: { format: string; forceAuthentication?: boolean; signal?: AbortSignal }): Promise<CredentialBundle> };
}

export interface PluginInstance {
  services?: ServiceDefinition[];
  /** Made available to dependent plugins via ctx.require(). */
  exports?: unknown;
  dispose?(): void | Promise<void>;
}

export type PluginSetup = (ctx: PluginContext) => PluginInstance | Promise<PluginInstance>;

export interface AccountInfo {
  /** Stable id at the provider. New browser-profile connections remain independent. */
  id?: string;
  /** Human readable, e.g. an email address or username. */
  label: string;
  avatarUrl?: string;
}

/** What Switchboard knows about one connected account. */
export type ConnectionKind = 'http' | 'mcp';

export interface Connection {
  /** Core-owned account/target binding. Absent on older cores and credential sources. */
  bindingRevision?: string;
  /** Omitted by older plugins; defaults to HTTP. */
  kind?: ConnectionKind;
  id: string;
  /** Core-owned local authentication profile; never part of credential bundles. */
  browserProfileId?: string;
  name: string;
  serviceId: string;
  methodId: string;
  /** Values of the auth method's fields entered by the user. */
  config: Record<string, any>;
  credentials: any;
  account?: AccountInfo;
}

export interface OutgoingRequest {
  method: string;
  url: URL;
  headers: Headers;
}

export interface Connected {
  credentials: any;
  account?: AccountInfo;
  /** Replaces the user's config (e.g. to drop values that should not be kept). */
  config?: Record<string, any>;
}

export type DeviceAuthorization = {
  /** Seconds until pairing expires. */
  expiresIn?: number;
  /** Seconds between polls. */
  interval?: number;
} & ({
  userCode: string;
  verificationUri: string;
  verificationUriComplete?: string;
  qrCode?: never;
  qrExpiresAt?: never;
  browser?: never;
} | {
  /** Raw pairing text. The browser renders it locally, never via a third party. */
  qrCode: string;
  /** Unix milliseconds when this QR expires, independent of the overall flow. */
  qrExpiresAt?: number;
  instructions?: string;
  browser?: never;
  userCode?: never;
  verificationUri?: never;
  verificationUriComplete?: never;
} | {
  /** Authentication is managed by a browser launched by the plugin. */
  browser: true;
  instructions: string;
  userCode?: never;
  verificationUri?: never;
  verificationUriComplete?: never;
  qrCode?: never;
  qrExpiresAt?: never;
});

/**
 * Result of a connect step:
 *  - Connected: done
 *  - { redirect }: send the user's browser there; the provider returns to ctx.callbackUrl
 *  - { device }: present pairing instructions and poll() until done
 */
export type ConnectStep =
  | Connected
  | { redirect: string; pending?: any }
  | { device: DeviceAuthorization; pending?: any };

export type PollResult = Connected | { wait: true; pending?: any; interval?: number; device?: DeviceAuthorization };

export interface ConnectArgs {
  config: Record<string, any>;
  callbackUrl: string;
  /** Opaque value to pass as OAuth `state`. */
  state: string;
  /** Set when re-authenticating an existing connection. */
  connection?: Connection;
  browserProfile?: AuthenticationProfile;
}

export interface TokenResult {
  accessToken: string;
  tokenType?: string;
  expiresAt?: number;
  /** Updated credentials to persist (e.g. after a refresh). */
  credentials?: any;
}

export interface ReusableCredentials {
  kind: 'static' | 'oauth';
  /** Versioned authentication bundle format; matching field names alone are not compatible. */
  format: string;
  /** Immutable authority/client context. Never returned to clients. */
  context(config: Record<string, any>): string;
  requiredScopes?(config: Record<string, any>): string[];
  grantedScopes?(credentials: any): string[];
  /** Applies semantic provider scope implications, e.g. full Drive includes readonly Drive. */
  coversScopes?(granted: string[], required: string[]): boolean;
  configKeys?: string[];
  applyToken?(req: OutgoingRequest, conn: Connection, token: TokenResult): void | Promise<void>;
  exportCredentials?(credentials: any): any;
  importCredentials?(credentials: any): any;
  prepare?(config: Record<string, any>, previous: any): any;
  validate?(conn: Connection): Promise<AccountInfo | undefined>;
  /** Required for shared OAuth: enforce the consumer's resource and permission boundary. */
  allowRequest?(req: OutgoingRequest, conn: Connection): boolean;
}

export interface CredentialBundle { format: string; bundle: any; account: AccountInfo }
export interface CredentialProvider {
  format: string;
  provide(conn: Connection, opts: { forceAuthentication: boolean; signal?: AbortSignal; persistCredentials(credentials: any): void | Promise<void> }): Promise<Omit<CredentialBundle, 'format'> & { credentials?: any }>;
}
/** Allowlisted lifecycle metadata; contains no browser output or request/profile data. */
export interface AuthenticationBrowserDiagnostics {
  exitCode: number | null;
  signal: string | null;
  ready: boolean;
  /** A programmatic close/owner stop preceded the first failure, not inferred user intent. */
  expectedShutdown: boolean;
}
export interface AuthenticationBrowserFailure extends Error {
  browserFailure?: Readonly<AuthenticationBrowserDiagnostics>;
}
/** Private pipe control, available only for the duration of run(). No TCP endpoint. */
export interface AuthenticationBrowser {
  /** Optional on older runtimes; resolves with the first terminal failure. */
  failure?: Promise<AuthenticationBrowserFailure>;
  call(method: string, params?: any, sessionId?: string, timeout?: number): Promise<any>;
  subscribe(listener: (event: any) => void): () => void;
  page(url: string, browserContextId?: string): Promise<AuthenticationPage>;
  exit: Promise<unknown>;
}
export interface AuthenticationPage {
  sessionId: string; targetId: string;
  call(method: string, params?: any, timeout?: number): Promise<any>;
}
export interface AuthenticationProfile {
  id: string;
  /** Serializes with every other plugin using this profile, including while waiting. */
  run<T>(options: { headless: boolean; browserPath?: string; signal?: AbortSignal; timeoutMs?: number }, operation: (browser: AuthenticationBrowser, signal: AbortSignal) => Promise<T>): Promise<T>;
}

export interface AuthMethod {
  /** Stable authoritative target identity for policy continuity across reconnects.
   * Core also requires matching fresh provider account IDs and method IDs.
   * Return undefined when continuity cannot be proven. Do not use display labels,
   * session IDs, credential references, or unverified caller-provided identity. */
  connectionPolicyTarget?(connection: Connection): string | undefined;

  /** Opt in to browser approval with a user-entered device code or PIN. */
  deviceVerification?: boolean;
  /** Stop Connect at the owner-local bootstrap preflight, before invoking the method.
   * The named boolean Connect field must be explicitly acknowledged on this request. */
  ownerBootstrap?: { acknowledgementField: string };
  /** Opt in for a browser on the host. freshLocal requires local Connect with a new profile. */
  browserProfile?: { freshLocal?: boolean; legacyPath?(connection: Connection): string | undefined; browserPath?: string; browserFamily?: 'chrome' | 'edge' };
  /** Release pending plugin resources when a connect flow is cancelled or expires. */
  cancel?(pending: any): void | Promise<void>;
  /** Sharing API access never implies sharing credentials. Providers require an explicit peer credential grant. */
  credentialProvider?: CredentialProvider;
  credentialConsumer?: { format: string; field: string };
  reusable?: ReusableCredentials;
  /** Unique within the service, e.g. "oauth", "device", "token". */
  id: string;
  name: string;
  description?: string;
  /** Asked from the user when connecting with this method. */
  fields?: Field[];
  /** When set, the method is shown but cannot be used (e.g. "Not configured by an administrator"). */
  unavailable?: string;
  /** Keep existing connections usable without offering this legacy method in setup. */
  hidden?: boolean;
  connect(args: ConnectArgs): Promise<ConnectStep> | ConnectStep;
  /** Completes a redirect flow. `params` are the query parameters the provider returned. */
  callback?(args: ConnectArgs & { pending: any; params: Record<string, string> }): Promise<Connected>;
  /** Advances a device flow. */
  poll?(args: ConnectArgs & { pending: any }): Promise<PollResult>;
  /**
   * Adds credentials to an outgoing request. `force` is set when a previous attempt got a 401,
   * so cached tokens should be refreshed. Return new credentials to persist them.
   */
  authorize(req: OutgoingRequest, conn: Connection, opts: { force?: boolean; signal?: AbortSignal; persistCredentials?: (credentials: any) => void | Promise<void> }): Promise<void | { credentials?: any }> | void | { credentials?: any };
  /** Message authentication before the operation session starts. For a definitive
   * rejection throw an Error with code='WEBSOCKET_AUTH_REJECTED'; core retries once
   * with force=true. Never include credentials in error messages. */
  authenticateWebSocket?(channel: WebSocketChannel, conn: Connection, opts: { force: boolean; signal: AbortSignal }): Promise<void | { credentials?: any }>;
  /** Hands out a usable bearer token, for scripts that use a provider SDK directly. */
  token?(conn: Connection, opts: { force?: boolean; signal?: AbortSignal; persistCredentials?: (credentials: any) => void | Promise<void> }): Promise<TokenResult>;
  /** Optional deletion precondition. Unlike revoke, failures prevent deletion. */
  beforeDelete?(conn: Connection): Promise<void> | void;
  /** Called when the connection is deleted. Never remove core-owned browser data. */
  revoke?(conn: Connection): Promise<void>;
}

/**
 * Reviewed, opt-in JSON projection for audited local data calls only.
 * Exact origin/path/method/auth profile and HTTP 200; unknown fields are dropped.
 */
export interface OutputPreviewRule {
  origin: string;
  method: 'GET';
  path: string;
  authMethods: string[];
  fields: Record<string, { maxBytes: number }>;
}

export interface ServiceDefinition {
  /** Opt-in administrator-only booleans. Missing/invalid values always mean false.
   * These are independent of connect fields, plugin settings and shared credentials. */
  connectionPolicies?: { key: string; label: string; description?: string }[];
  outputPreviews?: OutputPreviewRule[];
  /** Optional provider-independent contract, alongside existing APIs. */
  contracts?: ContractDefinition;
  /** Omitted by existing plugins; defaults to HTTP. */
  kind?: ConnectionKind;
  /** Globally unique, e.g. "gmail". */
  id: string;
  name: string;
  description?: string;
  /** SVG markup, a data: URI, an https URL, or a file relative to the plugin directory. */
  icon?: string;
  docsUrl?: string;
  /** Relative request URLs resolve against this. */
  baseUrl?: string | ((conn: Connection) => string | undefined);
  /**
   * Hosts credentials may be sent to. Entries may start with "*." for subdomains.
   * Defaults to the host of baseUrl.
   */
  allowedHosts?: string[] | ((conn: Connection) => string[]);
  /**
   * OpenAPI (3.x) or Swagger (2.0) document: a URL, or the parsed document.
   * When its server is a placeholder or not an allowed host, the connection's base URL is used instead.
   */
  openapi?: string | object | ((conn: Connection) => string | object | undefined | Promise<string | object | undefined>);
  /** Optional alongside REST. Endpoint and credentials are never client inputs. */
  websocket?: WebSocketCapability;
  authMethods: AuthMethod[];
}

export interface WebSocketOperation {
  id: string;
  title: string;
  description?: string;
  mode: 'command' | 'subscription';
  /** Run this finite command on its own quota-managed adapter session. */
  dedicatedSession?: boolean;
  /** Allow modern MCP clients to receive an asynchronous task for this command. */
  taskEligible?: boolean;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  eventSchema?: Record<string, unknown>;
  /** Dedicated REST endpoint relative to /api/connections/:ref/plugin. Commands only. */
  rest?: { method: 'GET' | 'POST' | 'PUT'; path: string };
  readOnlyHint?: boolean;
  idempotentHint?: boolean;
}

/** A single receive consumer (authentication first, then the protocol session).
 * Frames arriving before receive() are buffered. No socket implementation import
 * is necessary. Plugins must discard late replies to cancelled commands. */
export interface WebSocketChannel {
  send(data: string | Uint8Array): Promise<void>;
  receive(signal?: AbortSignal): Promise<string | Uint8Array>;
  closed: Promise<void>;
}

export interface WebSocketSession {
  call(operationId: string, args: Record<string, unknown>, signal: AbortSignal): Promise<unknown>;
  subscribe?(operationId: string, args: Record<string, unknown>, emit: (event: unknown) => void, signal: AbortSignal): Promise<{ stop?: () => void | Promise<void> }>;
  dispose?(): void | Promise<void>;
}

export interface WebSocketCapability {
  /** Allow authenticated, unpooled raw frame relay to the fixed endpoint. */
  proxy?: boolean;
  endpoint: string | ((conn: Connection) => string);
  operations: WebSocketOperation[];
  createSession(args: { channel: WebSocketChannel; connection: Connection; signal: AbortSignal }): WebSocketSession | Promise<WebSocketSession>;
}

/** HTTP requests remain bound to the current connection and its permission boundary. */
export interface ContractRequest { method: string; url: string; pathParams?: Record<string,string>; query?: [string,string][]; headers?: [string,string][]; body?: Uint8Array|string|null }
export type Category = 'calendar' | 'email' | 'messaging' | 'filesystem';
export type Coverage = { complete: boolean; reason?: string };
export interface Page<T> { items: T[]; nextCursor?: string; coverage: Coverage }
export interface Resource { id: string; version?: string }
export interface Calendar extends Resource { name: string; timeZone: string | null; canWrite: boolean | null }
export interface CalendarEvent extends Resource {
  calendarId: string; title: string; description?: string; location?: string;
  start: { date: string } | { dateTime: string; timeZone: string };
  /** All-day end dates are exclusive. */
  end: { date: string } | { dateTime: string; timeZone: string };
  seriesId?: string; occurrenceId?: string;
}
export interface MailCollection extends Resource {
  name: string;
  kind: 'folder' | 'label' | 'virtual';
  role?: 'inbox' | 'sent' | 'drafts' | 'trash' | 'archive' | 'spam' | null;
  canWrite?: boolean | null;
}
export interface Address { address: string; name?: string }
export interface EmailMessage extends Resource {
  subject: string;
  from: Address[];
  to: Address[];
  collectionIds: string[];
  text: string | null;
  html?: string | null;
  isRead: boolean | null;
  draft: boolean;
  cc?: Address[];
  bcc?: Address[];
  replyTo?: Address[];
  isFlagged?: boolean | null;
  receivedAt?: string | null;
  sentAt?: string | null;
  threadId?: string;
  hasAttachments?: boolean | null;
  contentState: 'available' | 'unavailable' | 'restricted' | 'deleted';
}
export interface EmailDraft extends Resource { message: EmailMessage }
export interface Conversation extends Resource { title: string; kind: 'direct' | 'group' | 'channel' | 'agent'; unread: number | null; updatedAt?:string|null }
export interface Message extends Resource {
 conversationId:string; text:string|null; authorId:string|null; authorDisplayName?:string|null; createdAt:string|null; isOwn:boolean|null;
 contentState:'available'|'unavailable'|'restricted'|'deleted'; contentType:'text'|'media'|'poll'|'system'|'unknown';
 threadId?:string;replyToId?:string;
 reactions?:{emoji:string;count:number|null;me:boolean|null}[];
}
export interface WriteReceipt { status: 'accepted' | 'rejected' | 'uncertain'; resourceId?: string; version?: string; code?: string }
export interface ContractContext {
  connection: Connection; signal: AbortSignal;
  /** Guaranteed for filesystem invocations. Opaque connection/caller scope, stable across peer reconnects. */
  callerScope?: string;
  /** Supplied by core for contract invocations. Call immediately before a native effect and after awaits.
   * Filesystem providers must also recheck current root policy, binding generation and entry restrictions. */
  /** A background task supplies its own signal to revalidate access after the submitting
   * request ends. Always check before each effect; abort tasks on provider disposal. */
  checkAccess?(options?: { signal: AbortSignal }): Promise<void>;
  /** Core write intent key; absent for reads. Reuse when calling a nested durable write ledger. */
  idempotencyKey?:string;
  /** Bound to this connection; uses Switchboard's normal authorization/host checks. */
  request(input: ContractRequest): Promise<Response>;
}
export interface FilesystemAuthorizationContext { connection: Connection; signal: AbortSignal; callerScope: string }
export interface ContractOperation {
  /** Required for filesystem: live root/entry/transfer policy check before dispatch AND receipt replay.
   * Must be free of effects. Core also invokes it from context.checkAccess(). */
  authorize?(input: Record<string, unknown>, context: FilesystemAuthorizationContext): void | Promise<void>;
  category: Category; readOnly: boolean;
  inputSchema: Record<string, unknown>; outputSchema: Record<string, unknown>;
  /** Additional constraints for this binding, intersected with canonical/static schemas. */
  inputConstraints?(connection: Connection): Record<string, unknown> | Promise<Record<string, unknown>>;
  invoke(input: Record<string, unknown>, context: ContractContext): Promise<unknown>;
}
export interface ContractChangeBatch { events: {sourceId:string;event:ChangeEvent}[]; checkpoint:string }
export interface ContractWatchContext extends ContractContext {
  /** Resolves only after events and the native checkpoint are durably committed. */
  publish(batch:ContractChangeBatch):Promise<void>;
}
export interface ContractDefinition {
  /** Read-only native receive loop. Run until signal aborts; release listeners/sockets in finally.
   * Checkpoints are independent of collect(). Acknowledge upstream only after publish resolves. */
  watch?(input:{checkpoint?:string},context:ContractWatchContext):Promise<void>;
  /** Read-only reconciliation. Checkpoint and events commit together in the core. */
  collect?(input:{checkpoint?:string},context:ContractContext):Promise<{events:{sourceId:string;event:ChangeEvent}[];checkpoint:string}>;
  version: 1;
  operations: Record<string, ContractOperation>;
  /** Must report effective connection permissions, without exposing credentials. */
  available(connection: Connection): string[] | Promise<string[]>;
}
export interface ChangeEvent {
  category: Category; type: 'created' | 'updated' | 'deleted' | 'invalidated' | 'resync.required';
  resourceType: string; resourceId?: string; collectionId?: string; version?: string;
  occurredAt?: string;
}

/** A provider may throw this only for a known failure with no effect. Use stable filesystem codes.
 * Do not include host paths or provider messages. Unknown outcomes must omit definitive. */
export interface FilesystemRejection { code: string; definitive: true; retryAfterMs?: number; size?: string }
export interface FilesystemContext extends ContractContext { callerScope: string; checkAccess(options?: { signal: AbortSignal }): Promise<void> }
export type FilesystemPath = string[];
export interface FilesystemEntry { path: FilesystemPath; name: string; kind: 'file' | 'directory'; modifiedAt: string | null; size?: string; version?: string; id?: string }
export interface FilesystemRoot {
  rootId: string; name: string; mode: 'read-only' | 'read-write'; operations: string[];
  capabilities: {
    nameComparison: 'sensitive' | 'insensitive' | 'provider'; directories: 'real' | 'virtual';
    persistentEmptyDirectories: boolean; emptyOnlyDelete: boolean; renameKinds: ('file' | 'directory')[];
    atomicRename: boolean; atomicReplace: boolean; versionPinnedReads: boolean;
    uploadDispositions: ('create' | 'replace')[]; resumeLifetimeMs: number; restartSurvival: boolean;
  };
  limits: { inlineBytes: number; chunkBytes: number; maxObjectBytes: string };
}
export interface FilesystemUpload { transferId: string; state: 'staging' | 'committed' | 'aborted'; nextOffset: string; chunkBytes: number; expiresAt: string }
