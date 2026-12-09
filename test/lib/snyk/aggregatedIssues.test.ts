import { createFromJSON, DepGraphData } from '@snyk/dep-graph';

import { getVulnPathsForPkgVersionFromGraph } from '../../../src/lib/snyk/aggregatedIssues';
import { getNewIssues } from '../../../src/lib/snyk/issues';
import * as utils from '../../../src/lib/utils/utils';

const graphOf = (
  pkgManager: string,
  root: string,
  deps: { [pkg: string]: string[] },
) => {
  const id = (name: string, version: string) => `${name}@${version}`;
  const all = [root, ...Object.keys(deps)];
  return createFromJSON({
    schemaVersion: '1.2.0',
    pkgManager: { name: pkgManager },
    pkgs: all.map((pkg) => {
      const [name, version] = pkg.split('@').filter(Boolean);
      const full = pkg.startsWith('@') ? `@${name}` : name;
      return { id: id(full, version), info: { name: full, version } };
    }),
    graph: {
      rootNodeId: 'root-node',
      nodes: [
        {
          nodeId: 'root-node',
          pkgId: root,
          deps: Object.keys(deps)
            .filter((pkg) => !Object.values(deps).some((d) => d.includes(pkg)))
            .map((nodeId) => ({ nodeId })),
        },
        ...Object.entries(deps).map(([pkg, children]) => ({
          nodeId: pkg,
          pkgId: pkg,
          deps: children.map((nodeId) => ({ nodeId })),
        })),
      ],
    },
  } as DepGraphData);
};

const image = graphOf('deb', 'docker-image|app@1.0', {
  'gnupg2@2.4.4-2ubuntu17.6': ['gnupg2/gpgv@2.4.4-2ubuntu17.6'],
  'gnupg2/gpgv@2.4.4-2ubuntu17.6': [],
  'gnupg2/gnupg-utils@2.4.4-2ubuntu17.6': [],
  'gnupg@2.4.4-2ubuntu17.6': [],
  'wget@1.21.4-1ubuntu4.5': [],
});

describe('getVulnPathsForPkgVersionFromGraph', () => {
  it('finds every binary of the source of an OS package', () => {
    expect(
      getVulnPathsForPkgVersionFromGraph(
        'gnupg2/gnupg-utils',
        '2.4.4-2ubuntu17.6',
        image,
      ),
    ).toEqual([
      ['gnupg2@2.4.4-2ubuntu17.6'],
      ['gnupg2@2.4.4-2ubuntu17.6', 'gnupg2/gpgv@2.4.4-2ubuntu17.6'],
      ['gnupg2/gnupg-utils@2.4.4-2ubuntu17.6'],
    ]);
  });

  it('finds the binaries of a source from the binary named as it', () => {
    expect(
      getVulnPathsForPkgVersionFromGraph('gnupg2', '2.4.4-2ubuntu17.6', image),
    ).toHaveLength(3);
  });

  it('finds an OS package alone in its source', () => {
    expect(
      getVulnPathsForPkgVersionFromGraph('wget', '1.21.4-1ubuntu4.5', image),
    ).toEqual([['wget@1.21.4-1ubuntu4.5']]);
  });

  it('keeps a package missing from the depgraph as a top level path', () => {
    expect(
      getVulnPathsForPkgVersionFromGraph('curl', '8.5.0-2ubuntu10.16', image),
    ).toEqual([['curl@8.5.0-2ubuntu10.16']]);
  });

  it('does not take an npm scope for a source', () => {
    const npm = graphOf('npm', 'app@1.0.0', {
      '@babel/core@7.0.0': [],
      '@babel/parser@7.0.0': [],
    });
    expect(
      getVulnPathsForPkgVersionFromGraph('@babel/core', '7.0.0', npm),
    ).toEqual([['@babel/core@7.0.0']]);
  });

  it('leaves no known issue of a sibling binary new', () => {
    utils.init();
    const issue = {
      id: 'SNYK-UBUNTU2404-GNUPG2-20537324',
      severity: 'low',
      packageName: 'gnupg2/gnupg-utils',
      version: '2.4.4-2ubuntu17.6',
    };
    const monitored = getVulnPathsForPkgVersionFromGraph(
      issue.packageName,
      issue.version,
      image,
    ).map((from) => ({ ...issue, from }));
    const tested = [
      ['gnupg2/gnupg-utils@2.4.4-2ubuntu17.6'],
      ['gnupg2@2.4.4-2ubuntu17.6', 'gnupg2/gpgv@2.4.4-2ubuntu17.6'],
    ].map((path) => ({ ...issue, from: ['docker-image|app@1.0', ...path] }));
    expect(
      getNewIssues(monitored as any, tested as any, 'low', 'inline'),
    ).toEqual([]);
  });
});
