import { analytics } from 'https://esm.sh/@heycatch/sdk@0.8.6';

analytics.init({
  projectKey: 'hck_pk_8ul7GkTV401HXFkgkzhUVAbvyfoKFHn6',
  site: 'landing',
  requestBatching: false,
  install: {
    framework: 'web',
    agent: 'other',
  },
});

window.__heycatch = analytics;
export { analytics };
