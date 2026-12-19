/** An adapter may use this only when it can prove no signature was produced or released. Never use for a timeout. */
export class DefinitelyNotSignedError extends Error {}
