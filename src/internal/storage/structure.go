package storage

// 按引擎读取实际结构元数据（表、列可空性、唯一键、外键）并与逻辑契约比对。
// SQLite 使用 PRAGMA，MySQL 使用 information_schema；两者输出统一的规范化形态，避免比较原始 DDL 文本。

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// tableShape 是单个表的规范化结构形态。
type tableShape struct {
	columns     map[string]bool // 列名 → 是否非空
	uniqueKeys  map[string]bool // 规范化列序列，如 "user_id" 或 "a,b"
	foreignKeys map[string]bool // "列序列->被引用表"
}

// VerifyStructure 读取当前引擎的实际结构，与逻辑契约比对；存在漂移时返回具体差异。
func VerifyStructure(ctx context.Context, st *Store) error {
	shape, err := st.readSchemaShape(ctx)
	if err != nil {
		return err
	}
	drift := compareShape(shape, logicalContract)
	if len(drift) == 0 {
		return verifyTokenFamily(ctx, st)
	}
	const maxReported = 8
	if len(drift) > maxReported {
		return fmt.Errorf("数据库结构漂移（共 %d 项）: %s 等", len(drift), strings.Join(drift[:maxReported], "；"))
	}
	return fmt.Errorf("数据库结构漂移（共 %d 项）: %s", len(drift), strings.Join(drift, "；"))
}

func (s *Store) readSchemaShape(ctx context.Context) (map[string]tableShape, error) {
	tables, err := s.listTables(ctx)
	if err != nil {
		return nil, err
	}
	shape := make(map[string]tableShape, len(tables))
	for _, table := range tables {
		var one tableShape
		if s.driver == DriverSQLite {
			one, err = s.readSQLiteTableShape(ctx, table)
		} else {
			one, err = s.readMySQLTableShape(ctx, table)
		}
		if err != nil {
			return nil, fmt.Errorf("读取表 %s 结构: %w", table, err)
		}
		shape[table] = one
	}
	return shape, nil
}

func newTableShape() tableShape {
	return tableShape{
		columns:     map[string]bool{},
		uniqueKeys:  map[string]bool{},
		foreignKeys: map[string]bool{},
	}
}

func (s *Store) readSQLiteTableShape(ctx context.Context, table string) (tableShape, error) {
	shape := newTableShape()

	// table_info: cid, name, type, notnull, dflt_value, pk。INTEGER PRIMARY KEY 的 notnull 为 0，按主键视为非空。
	rows, err := s.read().QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%q)`, table))
	if err != nil {
		return shape, err
	}
	type pkColumn struct {
		position int
		name     string
	}
	var pkCols []pkColumn
	for rows.Next() {
		var cid, notNull, pk int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			_ = rows.Close()
			return shape, err
		}
		shape.columns[name] = notNull == 1 || pk > 0
		if pk > 0 {
			pkCols = append(pkCols, pkColumn{position: pk, name: name})
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return shape, err
	}
	_ = rows.Close()
	if len(pkCols) > 0 {
		sort.Slice(pkCols, func(i, j int) bool { return pkCols[i].position < pkCols[j].position })
		names := make([]string, len(pkCols))
		for i, c := range pkCols {
			names[i] = c.name
		}
		shape.uniqueKeys[strings.Join(names, ",")] = true
	}

	// index_list: seq, name, unique, origin, partial；只收集唯一索引并读取其列顺序。
	idxRows, err := s.read().QueryContext(ctx, fmt.Sprintf(`PRAGMA index_list(%q)`, table))
	if err != nil {
		return shape, err
	}
	var uniqueIndexes []string
	for idxRows.Next() {
		var seq, unique, partial int
		var name, origin string
		if err := idxRows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			_ = idxRows.Close()
			return shape, err
		}
		if unique == 1 {
			uniqueIndexes = append(uniqueIndexes, name)
		}
	}
	if err := idxRows.Err(); err != nil {
		_ = idxRows.Close()
		return shape, err
	}
	_ = idxRows.Close()
	for _, index := range uniqueIndexes {
		infoRows, err := s.read().QueryContext(ctx, fmt.Sprintf(`PRAGMA index_info(%q)`, index))
		if err != nil {
			return shape, err
		}
		type indexColumn struct {
			seqno int
			name  string
		}
		var cols []indexColumn
		valid := true
		for infoRows.Next() {
			var seqno, cid int
			var name sql.NullString
			if err := infoRows.Scan(&seqno, &cid, &name); err != nil {
				_ = infoRows.Close()
				return shape, err
			}
			if !name.Valid {
				// 表达式索引不属于列级唯一约束契约。
				valid = false
				continue
			}
			cols = append(cols, indexColumn{seqno: seqno, name: name.String})
		}
		if err := infoRows.Err(); err != nil {
			_ = infoRows.Close()
			return shape, err
		}
		_ = infoRows.Close()
		if !valid || len(cols) == 0 {
			continue
		}
		sort.Slice(cols, func(i, j int) bool { return cols[i].seqno < cols[j].seqno })
		names := make([]string, len(cols))
		for i, c := range cols {
			names[i] = c.name
		}
		shape.uniqueKeys[strings.Join(names, ",")] = true
	}

	// foreign_key_list: id, seq, table, from, to, on_update, on_delete, match；按 id 聚合复合外键。
	fkRows, err := s.read().QueryContext(ctx, fmt.Sprintf(`PRAGMA foreign_key_list(%q)`, table))
	if err != nil {
		return shape, err
	}
	type fkGroup struct {
		table string
		cols  []indexedName
	}
	fks := map[int]*fkGroup{}
	for fkRows.Next() {
		var id, seq int
		var refTable, from, to, onUpdate, onDelete, match string
		if err := fkRows.Scan(&id, &seq, &refTable, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			_ = fkRows.Close()
			return shape, err
		}
		group := fks[id]
		if group == nil {
			group = &fkGroup{table: refTable}
			fks[id] = group
		}
		group.cols = append(group.cols, indexedName{seq: seq, name: from})
	}
	if err := fkRows.Err(); err != nil {
		_ = fkRows.Close()
		return shape, err
	}
	_ = fkRows.Close()
	for _, group := range fks {
		sort.Slice(group.cols, func(i, j int) bool { return group.cols[i].seq < group.cols[j].seq })
		names := make([]string, len(group.cols))
		for i, c := range group.cols {
			names[i] = c.name
		}
		shape.foreignKeys[strings.Join(names, ",")+"->"+group.table] = true
	}
	return shape, nil
}

type indexedName struct {
	seq  int
	name string
}

func (s *Store) readMySQLTableShape(ctx context.Context, table string) (tableShape, error) {
	shape := newTableShape()

	colRows, err := s.read().QueryContext(ctx,
		`SELECT column_name, is_nullable FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? ORDER BY ordinal_position`, table)
	if err != nil {
		return shape, err
	}
	for colRows.Next() {
		var name, nullable string
		if err := colRows.Scan(&name, &nullable); err != nil {
			_ = colRows.Close()
			return shape, err
		}
		shape.columns[name] = nullable == "NO"
	}
	if err := colRows.Err(); err != nil {
		_ = colRows.Close()
		return shape, err
	}
	_ = colRows.Close()

	idxRows, err := s.read().QueryContext(ctx,
		`SELECT index_name, column_name FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = ? AND non_unique = 0 ORDER BY index_name, seq_in_index`, table)
	if err != nil {
		return shape, err
	}
	groups := map[string][]indexedName{}
	for idxRows.Next() {
		var indexName string
		var columnName sql.NullString
		if err := idxRows.Scan(&indexName, &columnName); err != nil {
			_ = idxRows.Close()
			return shape, err
		}
		if !columnName.Valid {
			continue // 函数索引
		}
		groups[indexName] = append(groups[indexName], indexedName{seq: len(groups[indexName]), name: columnName.String})
	}
	if err := idxRows.Err(); err != nil {
		_ = idxRows.Close()
		return shape, err
	}
	_ = idxRows.Close()
	for _, cols := range groups {
		names := make([]string, len(cols))
		for i, c := range cols {
			names[i] = c.name
		}
		shape.uniqueKeys[strings.Join(names, ",")] = true
	}

	fkRows, err := s.read().QueryContext(ctx,
		`SELECT constraint_name, column_name, referenced_table_name FROM information_schema.key_column_usage WHERE table_schema = DATABASE() AND table_name = ? AND referenced_table_name IS NOT NULL ORDER BY constraint_name, ordinal_position`, table)
	if err != nil {
		return shape, err
	}
	fkGroups := map[string]struct {
		refTable string
		cols     []string
	}{}
	for fkRows.Next() {
		var constraint, column, refTable string
		if err := fkRows.Scan(&constraint, &column, &refTable); err != nil {
			_ = fkRows.Close()
			return shape, err
		}
		group := fkGroups[constraint]
		group.refTable = refTable
		group.cols = append(group.cols, column)
		fkGroups[constraint] = group
	}
	if err := fkRows.Err(); err != nil {
		_ = fkRows.Close()
		return shape, err
	}
	_ = fkRows.Close()
	for _, group := range fkGroups {
		shape.foreignKeys[strings.Join(group.cols, ",")+"->"+group.refTable] = true
	}
	return shape, nil
}

// compareShape 把实际形态与契约比对，返回规范化排序后的漂移描述。
func compareShape(actual map[string]tableShape, contract []tableSpec) []string {
	var drift []string
	expectedTables := make(map[string]struct{}, len(contract))
	for _, spec := range contract {
		expectedTables[spec.Name] = struct{}{}
		shape, ok := actual[spec.Name]
		if !ok {
			drift = append(drift, "缺少表 "+spec.Name)
			continue
		}
		expectedCols := make(map[string]struct{}, len(spec.Columns))
		for _, col := range spec.Columns {
			expectedCols[col.Name] = struct{}{}
			notNull, exists := shape.columns[col.Name]
			if !exists {
				drift = append(drift, fmt.Sprintf("表 %s 缺少列 %s", spec.Name, col.Name))
				continue
			}
			if notNull != col.NotNull {
				drift = append(drift, fmt.Sprintf("表 %s 列 %s 可空性不符（期望非空=%v）", spec.Name, col.Name, col.NotNull))
			}
		}
		for name := range shape.columns {
			if _, ok := expectedCols[name]; !ok {
				drift = append(drift, fmt.Sprintf("表 %s 存在契约外列 %s", spec.Name, name))
			}
		}
		expectedKeys := make(map[string]struct{}, len(spec.UniqueKeys))
		for _, key := range spec.UniqueKeys {
			norm := strings.Join(key, ",")
			expectedKeys[norm] = struct{}{}
			if !shape.uniqueKeys[norm] {
				drift = append(drift, fmt.Sprintf("表 %s 缺少唯一约束 (%s)", spec.Name, norm))
			}
		}
		for key := range shape.uniqueKeys {
			if _, ok := expectedKeys[key]; !ok {
				drift = append(drift, fmt.Sprintf("表 %s 存在契约外唯一约束 (%s)", spec.Name, key))
			}
		}
		expectedFKs := make(map[string]struct{}, len(spec.ForeignKeys))
		for _, fk := range spec.ForeignKeys {
			norm := strings.Join(fk.Columns, ",") + "->" + fk.ReferencedTable
			expectedFKs[norm] = struct{}{}
			if !shape.foreignKeys[norm] {
				drift = append(drift, fmt.Sprintf("表 %s 缺少外键 (%s)", spec.Name, norm))
			}
		}
		for fk := range shape.foreignKeys {
			if _, ok := expectedFKs[fk]; !ok {
				drift = append(drift, fmt.Sprintf("表 %s 存在契约外外键 (%s)", spec.Name, fk))
			}
		}
	}
	for name := range actual {
		if _, ok := expectedTables[name]; !ok {
			drift = append(drift, "存在契约外表 "+name)
		}
	}
	sort.Strings(drift)
	return drift
}

// 列和索引不能保证授权删除时令牌随之失效，单独核对令牌族的级联约束。
func verifyTokenFamily(ctx context.Context, st *Store) error {
	q := `SELECT COUNT(*) FROM pragma_foreign_key_list('op_tokens') WHERE "from"='grant_hash' AND "table"='op_grants' AND "to"='grant_hash' AND on_delete='CASCADE'`
	if st.driver == DriverMySQL {
		q = `SELECT COUNT(*) FROM information_schema.referential_constraints r
JOIN information_schema.key_column_usage k USING (constraint_schema,table_name,constraint_name)
WHERE r.constraint_schema=DATABASE() AND r.table_name='op_tokens' AND r.delete_rule='CASCADE'
AND k.column_name='grant_hash' AND k.referenced_table_schema=DATABASE()
AND k.referenced_table_name='op_grants' AND k.referenced_column_name='grant_hash'`
	}
	var n int
	if err := st.QueryRow(ctx, q).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("数据库结构漂移：op_tokens.grant_hash 缺少指向 op_grants 的级联外键")
	}
	return nil
}
