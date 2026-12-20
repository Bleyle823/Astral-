import {
  openSync,
  writeSync,
  fsyncSync,
  closeSync,
  renameSync,
  existsSync,
  mkdirSync,
  readFileSync,
} from "node:fs";
import { join } from "node:path";

function fsyncDir(dir) {
  try {
    const fd = openSync(dir, "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    // Directory fsync is not available on Windows. The WAL file itself is fsynced.
  }
}

export class LeafStore {
  constructor(dir, state) {
    this.dir = dir;
    this.state = state;
  }

  static open(dir, init) {
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    const statePath = join(dir, "state.json");
    if (existsSync(statePath)) {
      const store = new LeafStore(dir, JSON.parse(readFileSync(statePath, "utf8")));
      store.recover();
      return store;
    }
    if (!init) throw new Error("store not initialized");
    const store = new LeafStore(dir, { keyId: init.keyId, height: init.height, next: 0 });
    store.persist();
    return store;
  }

  get walPath() {
    return join(this.dir, "wal.log");
  }
  get statePath() {
    return join(this.dir, "state.json");
  }
  get total() {
    return 2 ** this.state.height;
  }

  reserve() {
    const leaf = this.state.next;
    if (leaf >= this.total) throw new Error("leaf space exhausted");
    const fd = openSync(this.walPath, "a");
    try {
      writeSync(fd, `${this.state.keyId} ${leaf}\n`);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    this.state.next = leaf + 1;
    this.persist();
    return leaf;
  }

  recover() {
    let max = -1;
    if (existsSync(this.walPath)) {
      for (const line of readFileSync(this.walPath, "utf8").split("\n")) {
        const [id, nStr] = line.trim().split(" ");
        const n = Number(nStr);
        if (id === this.state.keyId && Number.isInteger(n) && n > max) max = n;
      }
    }
    const recovered = Math.max(this.state.next, max + 1);
    if (recovered !== this.state.next) {
      this.state.next = recovered;
      this.persist();
    }
  }

  persist() {
    const tmp = join(this.dir, "state.json.tmp");
    const fd = openSync(tmp, "w");
    try {
      writeSync(fd, JSON.stringify(this.state));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, this.statePath);
    fsyncDir(this.dir);
  }
}
