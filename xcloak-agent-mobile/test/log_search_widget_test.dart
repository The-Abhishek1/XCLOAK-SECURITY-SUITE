import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:xcloak_agent/admin/api.dart';
import 'package:xcloak_agent/admin/screens/hunt.dart';

class _LogFixture extends Fake implements DashboardApi {
  final saved = <Map<String, dynamic>>[];
  final requests = <Map<String, String>>[];
  int? ranId;

  @override
  Future<List> listLogSearches() async => List.of(saved);

  @override
  Future<bool> saveSearch(String name, String query) async {
    saved.add({'id': 8, 'name': name, 'query': query});
    return true;
  }

  @override
  Future<Map<String, dynamic>> runSavedLogSearch(int id, {required int limit}) async {
    ranId = id;
    return result(0);
  }

  @override
  Future<Map<String, dynamic>> searchLogPage(Map<String, String> filters) async {
    requests.add(filters);
    return result(int.parse(filters['page'] ?? '0'));
  }

  Map<String, dynamic> result(int page) => {
    'logs': [
      {
        'log_source': 'auth.log',
        'log_message': 'Receipt for page $page',
        'parsed_fields': '{"severity":"warning"}',
        'collected_at': '2026-12-16T11:30:00Z',
      },
    ],
    'total': 101,
    'page': page,
    'has_more': page == 0,
    'from': '2026-12-15T11:30:00Z',
    'to': '2026-12-16T11:30:00Z',
    'snapshot_id': '5023',
    'metadata_only': true,
  };
}

void main() {
  testWidgets('operators can save their first search', (tester) async {
    final api = _LogFixture();
    await tester.binding.setSurfaceSize(const Size(420, 850));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: LogSearchScreen(api: api))));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).first, 'severity:warning');
    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();
    await tester.enterText(find.widgetWithText(TextField, 'Search name'), 'Warnings');
    await tester.tap(find.widgetWithText(FilledButton, 'Save'));
    await tester.pumpAndSettle();

    expect(api.saved.single['query'], 'severity:warning');
    expect(find.widgetWithText(InputChip, 'Warnings'), findsOneWidget);
  });

  testWidgets('saved searches run with their stored scope and page through the same receipt window', (tester) async {
    final api = _LogFixture()
      ..saved.add({
        'id': 7,
        'name': 'Endpoint warnings',
        'query': 'severity:warning',
        'filters': {'agent_id': 11, 'source': 'auth.log'},
      });
    await tester.binding.setSurfaceSize(const Size(420, 850));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: LogSearchScreen(api: api))));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(InputChip, 'Endpoint warnings'));
    await tester.pumpAndSettle();
    expect(api.ranId, 7);
    expect(api.requests, isEmpty);

    await tester.tap(find.byTooltip('Next page'));
    await tester.pumpAndSettle();
    expect(api.requests.single, containsPair('snapshot_id', '5023'));
    expect(api.requests.single, containsPair('source', 'auth.log'));
    expect(api.requests.single, containsPair('agent_id', '11'));
    expect(api.requests.single, containsPair('metadata_only', '1'));
    expect(find.text('Page 2 · 101 matches'), findsOneWidget);
  });
}
