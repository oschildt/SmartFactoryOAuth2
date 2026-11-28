// $( function() {
$(document).ready(function() {
    var $document = $(document);

    $(".to_top").on("click keydown", function (event) {
        if (event.type === "keydown" && event.key !== "Enter" && event.key !== " ") {
            return;
        }

        event.preventDefault();

        var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        window.scrollTo({ top: 0, behavior: reduceMotion ? "instant" : "smooth" });
    });

    // Autocomplete search
    function searchNameStart(name, term) {
        return name.startsWith("$") && !term.startsWith("$") ? 1 : 0;
    }

    var search = $("#search input[name=q]").autocomplete({
        source: function (request, response) {
            var term = request.term.trim().toLowerCase();

            response(term === "" ? [] : ApiGen.elements.filter(function (item) {
                return item.name.slice(searchNameStart(item.name, term)).toLowerCase().startsWith(term);
            }));
        },
        select: function (event, ui) {
            window.location.href = ui.item.file;
        }
    }).autocomplete("instance");

    if (search) {
        search._renderItem = function (ul, item) {
            var term = this.term.trim();
            var start = item.labelPrefix.length + searchNameStart(item.name, term);
            var end = start + term.length;
            var label = $("<span>").html(item.label).text();
            var link = $("<a>").text(label.slice(0, start))
                .append($("<b>").text(label.slice(start, end)), document.createTextNode(label.slice(end)));

            return $("<li></li>")
                .data("item.autocomplete", item)
                .append(link)
                .appendTo(ul);
        };
    }


    // Select selected lines
    var matches = window.location.hash.substr(1).match(/^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$/);
    if (null !== matches) {
        var lists = matches[0].split(',');
        for (var i = 0; i < lists.length; i++) {
            var lines = lists[i].split('-');
            lines[0] = parseInt(lines[0]);
            lines[1] = parseInt(lines[1] || lines[0]);
            for (var j = lines[0]; j <= lines[1]; j++) {
                $('#' + j + ', #line-' + j).addClass('selected');
            }
        }

        var $firstLine = $('#' + parseInt(matches[0]));
        if ($firstLine.length > 0) {
            $document.scrollTop($firstLine.offset().top);
        }
    }

    // Save selected lines
    var lastLine;
    $('.numbers .l a, #source .line').click(function(event) {
        event.preventDefault();

        var selectedLine = this.id ? parseInt(this.id, 10) : $(this).parent().index() + 1;

        if (event.shiftKey) {
            if (lastLine) {
                for (var i = Math.min(selectedLine, lastLine); i <= Math.max(selectedLine, lastLine); i++) {
                    $('#' + i + ', #line-' + i).addClass('selected');
                }
            } else {
                 $('#' + selectedLine + ', #line-' + selectedLine).addClass('selected');
            }
        } else if (event.ctrlKey) {
              $('#' + selectedLine + ', #line-' + selectedLine).toggleClass('selected');
        } else {
           $('.l.selected, #source .line.selected, #source .source-line.selected')
                .not('#' + selectedLine + ', #line-' + selectedLine).removeClass('selected');
           $('#' + selectedLine + ', #line-' + selectedLine).addClass('selected');
        }

        lastLine = $('#' + selectedLine).hasClass('selected') ? selectedLine : null;

        // Update hash
        var lines = $('.numbers .l.selected, #source .line.selected')
            .map(function() {
                return parseInt($(this).attr('id'));
            })
            .get()
            .sort(function(a, b) {
                return a - b;
            });

        var hash = [];
        var list = [];
        for (var j = 0; j < lines.length; j++) {
            if (0 === j && j + 1 === lines.length) {
                hash.push(lines[j]);
            } else if (0 === j) {
                list[0] = lines[j];
            } else if (lines[j - 1] + 1 !== lines[j] && j + 1 === lines.length) {
                hash.push(list.join('-'));
                hash.push(lines[j]);
            } else if (lines[j - 1] + 1 !== lines[j]) {
                hash.push(list.join('-'));
                list = [lines[j]];
            } else if (j + 1 === lines.length) {
                list[1] = lines[j];
                hash.push(list.join('-'));
            } else {
                list[1] = lines[j];
            }
        }

        hash = '#' + hash.join(',');
        history.pushState(null, null, hash);
    });
});
