package docs

// 把接入指南使用的 Mermaid 时序图子集渲染成 SVG。
// 先识别参与者、消息和控制块，再计算坐标并绘图。解析失败时由调用方提供文本回退。

import (
	"fmt"
	"html"
	"strings"
)

type seqParticipant struct {
	ID    string
	Label string
}

type seqEventKind int

const (
	seqMessage seqEventKind = iota
	seqBlockStart
	seqBlockElse
	seqBlockEnd
)

type seqEvent struct {
	Kind   seqEventKind
	From   string
	To     string
	Dashed bool
	Label  string
	Tag    string // "alt" / "opt"
}

type seqBlockFrame struct {
	Tag      string
	Label    string
	StartRow int
	ElseRows []seqElseRow
	EndRow   int
}

type seqElseRow struct {
	Row   int
	Label string
}

// renderMermaidSequenceSVG 将 Mermaid sequenceDiagram 代码块渲染为无内联 style、符合严格 CSP 的内联 SVG。
func renderMermaidSequenceSVG(src string, diagramIndex int) (string, bool) {
	lines := strings.Split(src, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "sequenceDiagram" {
		return "", false
	}

	var participants []seqParticipant
	partIndex := make(map[string]int)
	ensureParticipant := func(id, label string) {
		if idx, ok := partIndex[id]; ok {
			if label != "" && participants[idx].Label == id {
				participants[idx].Label = label
			}
			return
		}
		if label == "" {
			label = id
		}
		partIndex[id] = len(participants)
		participants = append(participants, seqParticipant{ID: id, Label: label})
	}

	var events []seqEvent
	for _, raw := range lines[1:] {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "%%") {
			continue
		}
		if strings.HasPrefix(line, "participant ") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "participant "))
			if id, label, ok := strings.Cut(rest, " as "); ok {
				ensureParticipant(strings.TrimSpace(id), strings.TrimSpace(label))
			} else {
				ensureParticipant(rest, rest)
			}
			continue
		}
		if strings.HasPrefix(line, "alt ") {
			events = append(events, seqEvent{Kind: seqBlockStart, Tag: "ALT", Label: strings.TrimSpace(strings.TrimPrefix(line, "alt "))})
			continue
		}
		if strings.HasPrefix(line, "opt ") {
			events = append(events, seqEvent{Kind: seqBlockStart, Tag: "OPT", Label: strings.TrimSpace(strings.TrimPrefix(line, "opt "))})
			continue
		}
		if strings.HasPrefix(line, "else") {
			events = append(events, seqEvent{Kind: seqBlockElse, Label: strings.TrimSpace(strings.TrimPrefix(line, "else"))})
			continue
		}
		if line == "end" {
			events = append(events, seqEvent{Kind: seqBlockEnd})
			continue
		}
		if left, label, ok := strings.Cut(line, ":"); ok {
			var from, to string
			var dashed bool
			if a, b, ok := strings.Cut(left, "-->>"); ok {
				from, to, dashed = strings.TrimSpace(a), strings.TrimSpace(b), true
			} else if a, b, ok := strings.Cut(left, "->>"); ok {
				from, to, dashed = strings.TrimSpace(a), strings.TrimSpace(b), false
			} else if a, b, ok := strings.Cut(left, "-->"); ok {
				from, to, dashed = strings.TrimSpace(a), strings.TrimSpace(b), true
			} else if a, b, ok := strings.Cut(left, "->"); ok {
				from, to, dashed = strings.TrimSpace(a), strings.TrimSpace(b), false
			} else {
				continue
			}
			ensureParticipant(from, "")
			ensureParticipant(to, "")
			events = append(events, seqEvent{
				Kind:   seqMessage,
				From:   from,
				To:     to,
				Dashed: dashed,
				Label:  strings.TrimSpace(label),
			})
		}
	}

	if len(participants) < 2 || len(events) == 0 {
		return "", false
	}

	// 计算每个事件对应的垂直 Y 坐标与分组框范围。
	const (
		padX        = 36
		colGap      = 240
		actorW      = 156
		actorH      = 38
		topY        = 20
		firstRowY   = topY + actorH + 34
		msgStep     = 46
		selfStep    = 58
		blockTopPad = 32
		blockBotPad = 14
		elsePad     = 28
	)

	baseWidth := padX*2 + actorW + (len(participants)-1)*colGap
	colX := make([]int, len(participants))
	for i := range participants {
		colX[i] = padX + actorW/2 + i*colGap
	}

	type placedMsg struct {
		ev   seqEvent
		y    int
		step int
	}
	var placed []placedMsg
	var frames []seqBlockFrame
	var stack []int

	y := firstRowY
	stepNum := 0
	for _, ev := range events {
		switch ev.Kind {
		case seqBlockStart:
			frames = append(frames, seqBlockFrame{
				Tag:      ev.Tag,
				Label:    ev.Label,
				StartRow: y - 10,
			})
			stack = append(stack, len(frames)-1)
			y += blockTopPad
		case seqBlockElse:
			if len(stack) > 0 {
				idx := stack[len(stack)-1]
				frames[idx].ElseRows = append(frames[idx].ElseRows, seqElseRow{Row: y - 8, Label: ev.Label})
				y += elsePad
			}
		case seqBlockEnd:
			if len(stack) > 0 {
				idx := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				frames[idx].EndRow = y - 6
				y += blockBotPad
			}
		case seqMessage:
			stepNum++
			placed = append(placed, placedMsg{ev: ev, y: y, step: stepNum})
			if ev.From == ev.To {
				y += selfStep
			} else {
				y += msgStep
			}
		}
	}

	// 动态计算画布右边界，防止自调用环或长箭头标签在右侧被 viewBox 裁切。
	width := baseWidth
	const loopW = 44
	for _, m := range placed {
		fx := colX[partIndex[m.ev.From]]
		tx := colX[partIndex[m.ev.To]]
		labelText := fmt.Sprintf("%d. %s", m.step, m.ev.Label)
		estW := estimateTextWidth(labelText) + 16
		var rightEdge int
		if fx == tx {
			rightEdge = fx + loopW + 8 + estW + padX
		} else {
			midX := (fx + tx) / 2
			rightEdge = midX + estW/2 + padX
		}
		if rightEdge > width {
			width = rightEdge
		}
	}

	bottomActorY := y + 8
	height := bottomActorY + actorH + 20

	solidMarker := fmt.Sprintf("seq-arrow-solid-%d", diagramIndex)
	dashedMarker := fmt.Sprintf("seq-arrow-dashed-%d", diagramIndex)

	var b strings.Builder
	b.WriteString(`<figure class="diagram-card"><div class="diagram-scroll">`)
	fmt.Fprintf(&b, `<svg class="diagram-svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="OIDC 交互时序图" xmlns="http://www.w3.org/2000/svg">`,
		width, height, width, height)

	// 箭头定义
	fmt.Fprintf(&b, `<defs>`+
		`<marker id="%s" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`+
		`<path d="M 0 1 L 10 5 L 0 9 z" fill="#235341"/>`+
		`</marker>`+
		`<marker id="%s" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`+
		`<path d="M 0 1 L 10 5 L 0 9 z" fill="#525a55"/>`+
		`</marker>`+
		`</defs>`, solidMarker, dashedMarker)

	// 浅色背景
	fmt.Fprintf(&b, `<rect x="0" y="0" width="%d" height="%d" rx="8" fill="#ffffff"/>`, width, height)

	// alt / opt 分组框（在生命线之前渲染）
	frameLeft := padX - 10
	frameWidth := width - frameLeft*2
	for _, fr := range frames {
		if fr.EndRow <= fr.StartRow {
			continue
		}
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="#f5f7f5" fill-opacity="0.72" stroke="#cbd5d0" stroke-width="1"/>`,
			frameLeft, fr.StartRow, frameWidth, fr.EndRow-fr.StartRow)
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="42" height="20" rx="4" fill="#235341"/>`, frameLeft, fr.StartRow)
		fmt.Fprintf(&b, `<text x="%d" y="%d" fill="#ffffff" font-size="11" font-weight="600" text-anchor="middle" font-family="system-ui, sans-serif">%s</text>`,
			frameLeft+21, fr.StartRow+14, html.EscapeString(fr.Tag))
		if fr.Label != "" {
			fmt.Fprintf(&b, `<text x="%d" y="%d" fill="#202522" font-size="12" font-weight="500" font-family="system-ui, sans-serif">[%s]</text>`,
				frameLeft+50, fr.StartRow+14, html.EscapeString(fr.Label))
		}
		for _, er := range fr.ElseRows {
			fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#cbd5d0" stroke-width="1" stroke-dasharray="4 4"/>`,
				frameLeft, er.Row, frameLeft+frameWidth, er.Row)
			if er.Label != "" {
				fmt.Fprintf(&b, `<text x="%d" y="%d" fill="#525a55" font-size="12" font-family="system-ui, sans-serif">[%s]</text>`,
					frameLeft+12, er.Row+16, html.EscapeString(er.Label))
			}
		}
	}

	// 生命线
	for _, x := range colX {
		fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#c7d0cb" stroke-width="1.5" stroke-dasharray="5 5"/>`,
			x, topY+actorH, x, bottomActorY)
	}

	// 顶部与底部参与者卡片
	drawActor := func(x, yPos int, label string) {
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="#f5f7f5" stroke="#235341" stroke-width="1.5"/>`,
			x-actorW/2, yPos, actorW, actorH)
		fmt.Fprintf(&b, `<text x="%d" y="%d" fill="#183b2e" font-size="13" font-weight="600" text-anchor="middle" font-family="system-ui, sans-serif">%s</text>`,
			x, yPos+24, html.EscapeString(label))
	}
	for i, p := range participants {
		drawActor(colX[i], topY, p.Label)
		drawActor(colX[i], bottomActorY, p.Label)
	}

	// 消息箭头
	for _, m := range placed {
		fx := colX[partIndex[m.ev.From]]
		tx := colX[partIndex[m.ev.To]]
		stroke := "#235341"
		marker := solidMarker
		dashAttr := ""
		if m.ev.Dashed {
			stroke = "#525a55"
			marker = dashedMarker
			dashAttr = ` stroke-dasharray="6 4"`
		}
		labelText := fmt.Sprintf("%d. %s", m.step, m.ev.Label)

		if fx == tx {
			// 自调用环（文字带白色底衬，避免与右侧生命线重叠）
			loopH := 22
			estW := estimateTextWidth(labelText) + 14
			fmt.Fprintf(&b, `<path d="M %d %d L %d %d L %d %d L %d %d" fill="none" stroke="%s" stroke-width="1.6"%s marker-end="url(#%s)"/>`,
				fx, m.y+4, fx+loopW, m.y+4, fx+loopW, m.y+4+loopH, fx+4, m.y+4+loopH, stroke, dashAttr, marker)
			fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="20" rx="4" fill="#ffffff" fill-opacity="0.96"/>`,
				fx+loopW+4, m.y+5, estW)
			fmt.Fprintf(&b, `<text x="%d" y="%d" fill="#202522" font-size="12" font-family="system-ui, sans-serif">%s</text>`,
				fx+loopW+10, m.y+19, html.EscapeString(labelText))
			continue
		}

		// 跨参与者水平箭头
		x1, x2 := fx, tx
		if x1 < x2 {
			x2 -= 4
		} else {
			x2 += 4
		}
		midX := (fx + tx) / 2
		fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1.6"%s marker-end="url(#%s)"/>`,
			x1, m.y+12, x2, m.y+12, stroke, dashAttr, marker)
		// 文字底衬避免和中间生命线重叠
		estW := estimateTextWidth(labelText) + 14
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="20" rx="4" fill="#ffffff" fill-opacity="0.94"/>`,
			midX-estW/2, m.y-12, estW)
		fmt.Fprintf(&b, `<text x="%d" y="%d" fill="#202522" font-size="12" text-anchor="middle" font-family="system-ui, sans-serif">%s</text>`,
			midX, m.y+2, html.EscapeString(labelText))
	}

	b.WriteString(`</svg></div></figure>`)
	return b.String(), true
}

func estimateTextWidth(s string) int {
	w := 0
	for _, r := range s {
		if r > 127 {
			w += 12
		} else {
			w += 7
		}
	}
	return w
}
