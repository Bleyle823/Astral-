# Guardian model

`Guardian.tla` is the Astral guardian. TLC checks type safety, no migration thrash, that MIGRATING is only reached with two attesters and a top-tier verdict, and that ALERT is always escapable.

```
java -cp tla2tools.jar tlc2.TLC -config Guardian.cfg Guardian.tla
```

Supply `tla2tools.jar` from the TLA+ tools release. Java 17 or later.
