# Fills the 48 x 36 inch PosterNerd template from a content file, using PowerPoint itself.
# Every piece of text stays an ordinary text box, so the poster can be edited by hand afterwards.
# Running this again replaces the poster, so stop using it once people have started editing.
#   powershell -ExecutionPolicy Bypass -File docs\poster\build_poster.ps1 -Content docs\poster\csc240.json
param(
    [Parameter(Mandatory)][string]$Content,
    [string]$Template = "$env:USERPROFILE\Downloads\ponderingpeacock_48x36 (2).pptx",
    [string]$Preview = ""
)
$ErrorActionPreference = "Stop"
$folder = Split-Path (Resolve-Path $Content)
$data = Get-Content (Resolve-Path $Content) -Raw -Encoding UTF8 | ConvertFrom-Json
$out = Join-Path $folder $data.out
$IN = 72                       # points per inch
$columns = 0.72, 12.56, 24.41, 36.25   # left edge of each column, in inches
$pad = 0.3                     # inches between a box's edge and its contents
$parts = @{ abstract = 4, 5, 6; methodology = 7, 8, 9; results = 10, 11, 12; conclusion = 13, 14, 15; introduction = 16, 17, 18; references = 19, 20, 21 }

function Set-Marked($range, [string]$text) {
    # Puts text in a range, turning **bold** and *italic* marks into formatting.
    $plain = ""; $spans = @(); $bold = $false; $italic = $false; $start = 0
    foreach ($piece in [regex]::Split($text, '(\*\*|\*)')) {
        if ($piece -eq '**') { if ($bold) { $spans += , @($start, ($plain.Length - $start), 'b') }; $bold = -not $bold; $start = $plain.Length }
        elseif ($piece -eq '*') { if ($italic) { $spans += , @($istart, ($plain.Length - $istart), 'i') }; $italic = -not $italic; $istart = $plain.Length }
        else { $plain += $piece }
    }
    $range.Text = $plain
    foreach ($s in $spans) {
        if ($s[1] -le 0) { continue }
        $part = $range.Characters($s[0] + 1, $s[1])
        if ($s[2] -eq 'b') { $part.Font.Bold = -1 } else { $part.Font.Italic = -1 }
    }
}

function Add-Text($slide, $block, [double]$x, [double]$w, [double]$size) {
    $shape = $slide.Shapes.AddTextbox(1, $x * $IN, 0, $w * $IN, 20)
    $frame = $shape.TextFrame
    $frame.WordWrap = -1; $frame.AutoSize = 1
    [double]$inner = 0; if ($block.type -eq "callout") { $inner = 0.22 * $IN }
    $frame.MarginLeft = $inner; $frame.MarginRight = $inner; $frame.MarginTop = $inner * 0.8; $frame.MarginBottom = $inner * 0.8
    $range = $frame.TextRange
    if ($block.size) { $size = [double]$block.size }
    $range.Font.Name = "Arial"; $range.Font.Size = $size; $range.Font.Color.RGB = 0x191919
    $lines = @($block.text)
    Set-Marked $range ($lines -join "`r")
    $range.Font.Name = "Arial"; $range.Font.Size = $size; $range.Font.Shadow = 0
    $range.ParagraphFormat.Alignment = 1; $range.ParagraphFormat.SpaceWithin = 0.98
    $range.ParagraphFormat.LineRuleAfter = 0; $range.ParagraphFormat.LineRuleBefore = 0   # measure spacing in points, not lines
    $range.ParagraphFormat.SpaceBefore = 0; $range.ParagraphFormat.SpaceAfter = $size * 0.28
    if ($block.type -in "bullets", "numbers") {
        $range.ParagraphFormat.Bullet.Visible = -1
        if ($block.type -eq "numbers") { $range.ParagraphFormat.Bullet.Type = 2; $range.ParagraphFormat.Bullet.Style = 3 }
        else { $range.ParagraphFormat.Bullet.Character = 8226 }
        $two = $shape.TextFrame2.TextRange.ParagraphFormat
        $two.LeftIndent = $size * 1.15; $two.FirstLineIndent = -$size * 1.15
    }
    if ($block.type -eq "refs") {
        $two = $shape.TextFrame2.TextRange.ParagraphFormat
        $two.LeftIndent = $size * 2.1; $two.FirstLineIndent = -$size * 2.1
        $shape.TextFrame2.TextRange.ParagraphFormat.TabStops.Add(1, $size * 2.1) | Out-Null
    }
    if ($block.type -eq "heading") { $range.Font.Bold = -1; $range.Font.Color.RGB = 0x934F66; $range.ParagraphFormat.SpaceAfter = 0 }
    if ($block.type -eq "callout") { $shape.Fill.Visible = -1; $shape.Fill.ForeColor.RGB = 0xFBF1E6; $shape.Line.Visible = -1; $shape.Line.ForeColor.RGB = 0xA08436; $shape.Line.Weight = 3 }
    if ($block.type -eq "caption") { $range.Font.Color.RGB = 0x444444 }
    $range.Paragraphs($range.Paragraphs().Count).ParagraphFormat.SpaceAfter = 0
    return $shape
}

$powerpoint = New-Object -ComObject PowerPoint.Application
$deck = $powerpoint.Presentations.Open($Template, -1, -1, 0)   # an untitled copy, so the template can't be changed
try {
    $slide = $deck.Slides(1)
    $all = @{}; foreach ($i in 1..22) { $all[$i] = $slide.Shapes($i) }
    $all[22].Delete()                                             # the PosterNerd advertisement
    foreach ($pair in @(@(2, $data.title, $data.title_size), @(3, ($data.authors -join "`r"), 50))) {
        $range = $all[$pair[0]].TextFrame.TextRange
        $range.Text = $pair[1]; $range.Font.Name = "Arial"; $range.Font.Size = $pair[2]
    }
    $all[2].Top = 1.0 * $IN; $all[2].Height = 2.6 * $IN; $all[2].TextFrame.VerticalAnchor = 3; $all[2].Name = "Title"
    $all[3].Top = 4.0 * $IN; $all[3].Name = "Authors"
    if ($data.takeaway) {
        $all[2].Height = 1.9 * $IN; $all[3].Top = 5.0 * $IN
        $line = $slide.Shapes.AddTextbox(1, 3 * $IN, 3.15 * $IN, 42 * $IN, 60); $line.Name = "Takeaway"
        $line.TextFrame.TextRange.Text = $data.takeaway
        $line.TextFrame.TextRange.Font.Name = "Arial"; $line.TextFrame.TextRange.Font.Size = 54; $line.TextFrame.TextRange.Font.Italic = -1; $line.TextFrame.TextRange.Font.Shadow = 0
        $line.TextFrame.TextRange.Font.Color.RGB = 0xFFFFFF; $line.TextFrame.TextRange.ParagraphFormat.Alignment = 2
    }
    foreach ($box in $data.boxes) {
        if ($parts.ContainsKey($box.name)) {
            $ids = $parts[$box.name]
            $body, $old, $tab = $all[$ids[0]], $all[$ids[1]], $all[$ids[2]]
        }
        else {                                                        # an extra box, copied from a template one
            $ids = $parts[$box.like]
            $body = $all[$ids[0]].Duplicate().Item(1); $tab = $all[$ids[2]].Duplicate().Item(1); $old = $null
            $at = [double]($columns[$box.column - 1] * $IN); $body.Left = $at; $tab.Left = $at
        }
        $left = $body.Left / $IN; $width = $body.Width / $IN
        [double]$top = $box.top; [double]$bottom = $box.bottom          # JSON numbers arrive as decimals, which PowerPoint rejects
        $tab.Top = $top * $IN; $tab.TextFrame.TextRange.Text = $box.heading; $tab.TextFrame.TextRange.Font.Name = "Arial"; $tab.TextFrame.TextRange.Font.Size = 40
        $body.Top = ($top + 0.58) * $IN; $body.Height = ($bottom - $top - 0.58) * $IN
        if ($old) { $old.Delete() }; $tab.Name = "$($box.heading) heading"; $body.Name = "$($box.heading) box"
        $size = 28; if ($box.size) { $size = [double]$box.size }
        $made = @(); $total = 0.0
        foreach ($block in $box.blocks) {
            if ($block.type -eq "figure") {
                $file = (Resolve-Path (Join-Path $folder $block.path)).Path
                $shape = $slide.Shapes.AddPicture($file, 0, -1, ($left + $pad) * $IN, 0)
                $shape.LockAspectRatio = -1
                $share = 1.0; if ($block.scale) { $share = [double]$block.scale }
                $shape.Width = ($width - 2 * $pad) * $share * $IN
                $shape.Left = ($left + $width / 2) * $IN - $shape.Width / 2
                $shape.AlternativeText = $block.alt; $shape.Name = [IO.Path]::GetFileNameWithoutExtension($file)
            }
            else { $shape = Add-Text $slide $block ($left + $pad) ($width - 2 * $pad) $size }
            $made += $shape; $total += $shape.Height / $IN
        }
        $from = $top + 0.96 + $pad; $room = $bottom - $pad - $from
        # Text sits close to the figure or heading it belongs to; spare room goes between the topics.
        $loose = 0; $tight = 0
        for ($i = 1; $i -lt $made.Count; $i++) { if ($box.blocks[$i].join) { $tight++ } else { $loose++ } }
        $spare = $room - $total - $tight * 0.12
        $gap = 0.3; if ($loose) { $gap = [math]::Max(0.1, [math]::Min(0.75, $spare / $loose)) }
        $y = $from
        for ($i = 0; $i -lt $made.Count; $i++) {
            if ($i) { if ($box.blocks[$i].join) { $y += 0.12 } else { $y += $gap } }
            $made[$i].Top = $y * $IN; $y += $made[$i].Height / $IN
        }
        $left_over = $bottom - $pad - $y
        $note = ""; if ($left_over -lt -0.02) { $note = "  << TOO LONG" } elseif ($left_over -gt 1.2) { $note = "  << empty space" }
        "{0,-14} content {1,5:n1} in of {2,5:n1}, gap {3:n2}, left over {4,5:n2}{5}" -f $box.name, $total, $room, $gap, $left_over, $note
    }
    $deck.SaveAs($out, 24)
    $deck.SaveAs(($out -replace '\.pptx$', '.pdf'), 32)
    if ($Preview) { $slide.Export($Preview, "PNG", 4800, 3600) }
    "Saved $out"
}
catch { $_.ScriptStackTrace; throw }
finally { $deck.Close(); if ($powerpoint.Presentations.Count -eq 0) { $powerpoint.Quit() } }
