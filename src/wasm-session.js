'use strict';

/** @internal Expose one complete-message operation. */
module.exports = function (factory, backend, key, options, gcm, method, direction) {
  function select(context) {
    var session = {
      backend: context.backend, capacity: context.capacity, simd: context.simd,
      destroy: context.destroy
    };
    session[direction] = context[method];
    return session;
  }
  var instances = options.instances;
  var context = factory(key, {
    backend: backend,
    modules: instances === undefined ? options.modules : undefined,
    instances: instances,
    capacity: options.capacity,
    gcm: gcm
  });
  return select(context);
};
