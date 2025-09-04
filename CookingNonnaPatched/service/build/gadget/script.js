(function () {
  const LOG_PATH = "/tmp/frida_create_patch_min.log";
  const MAX_VAULT_NAME_LEN = 64;

  function logline(s) {
    try {
      const f = new File(LOG_PATH, "a");
      f.write('${new Date().toISOString()} ${s}\n');
      try { f.flush(); } catch (_) {}
      try { f.close(); } catch (_) {}
    } catch (e) {

    }
  }

  function findCreateVaultAddr() {
    try {
      const main = Process.mainModule.name;
      const syms = Module.enumerateSymbolsSync(main);
      for (let s of syms) if (s.name === "create_vault") return ptr(s.address);
      for (let s of syms) if (s.name.indexOf("create_vault") !== -1) return ptr(s.address);
    } catch (e) {
      logline('error: ${e.message || e}');
    }
    return null;
  }

  //helper za "varno" branje iz memory-a
  function readBytes(ptrObj, len) {
    try {
      if (!ptrObj || ptrObj.isNull()) return null;
      return Memory.readByteArray(ptrObj, Math.min(len, 1024));
    } catch (e) {
      return null;
    }
  }

  //prevers ce rabis sanitizirat
  function needsSanitize(arr) {
    if (!arr) return false;
    const u = new Uint8Array(arr);
    for (let i = 0; i < Math.min(u.length, MAX_VAULT_NAME_LEN); i++) {
      const b = u[i];
      if (b === 0x00) return false; //ce je ze null-terminated
      if (b === 0x0a || b === 0x0d) return false; //ce ze ma newline
    }
    return true;
  }

  const addr = findCreateVaultAddr();
  if (!addr) {
    logline("create_vault symbol not found");
    return;
  }

  try {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        try {
          const p = ptr(args[0]); //vault name ptr

          if (!p || p.isNull()) return;
          const bytes = readBytes(p, MAX_VAULT_NAME_LEN);
          if (!bytes) {
            logline("could not read memory");
            return;
          }

          //convertas v ascii (za logging)
          const arr = new Uint8Array(bytes);
          let preview = "";
          for (let i = 0; i < Math.min(16, arr.length); i++) {
            if (arr[i] === 0) { preview += "\\0"; break; }
            preview += String.fromCharCode(arr[i]);
          }
          logline("vault name preview: '${preview}'");

          if (needsSanitize(bytes)) {
            Memory.writeU8(p.add(   MAX_VAULT_NAME_LEN - 1), 0x00); //napises null
          }
        } catch (e) {
          logline('exception in onEnter: ${e.message || e}');
        }
      }
    });

    logline('hooked create_vault @ ${addr}');
  } catch (e) {
    logline('attach failed: ${e.message || e}');
  }

  logline("pls man");
})();
