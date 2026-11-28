<div id="firewall-tab"></div>

<div id="lister" style="font-size: large; float: right;">
    <a href="/show/listing/firewall/firewall" title="List">
        <i class="btn btn-default tab-btn fa fa-list-alt"></i>
    </a>
</div>
<div id="report_btn" style="font-size: large; float: right;">
    <a href="/show/report/firewall/firewall_report" title="Report">
        <i class="btn btn-default tab-btn fa fa-bar-chart-o"></i>
    </a>
</div>
<h2><i class="fa fa-fire-alt"></i> <span data-i18n="firewall.firewall"></span></h2>

<div id="firewall-msg" data-i18n="listing.loading" class="col-lg-12 text-center"></div>

<script>
$(document).on('appReady', function(){
    var esc = function(s) {
        return $('<div>').text(s == null ? '' : String(s)).html();
    };
    var safeJsonParse = function(raw) {
        try {
            return JSON.parse(raw);
        } catch (e) {
            return null;
        }
    };
    var showFwUnknownBadge = function() {
        $('#firewall-cnt')
            .text('?')
            .removeClass('alert-success alert-warning alert-danger alert-info')
            .addClass('alert-warning')
            .removeAttr('data-mr-badge-pending data-mr-badge-from-tab')
            
            .css('display', '');
    };

    // Do not claim from-tab until AJAX applies the final badge — prefetch may show enabled/disabled meanwhile.

    $.getJSON(appUrl + '/module/firewall/get_firewall_data/' + serialNumber, function(data){

        if (!data || !Array.isArray(data) || data.length == 0){
            $('#firewall-msg').text(i18n.t('no_data'));
            $('#firewall-cnt').empty().hide()
                .removeClass('alert-success alert-warning alert-danger alert-info')
                .removeAttr('data-mr-badge-pending')
                .attr('data-mr-badge-from-tab', '1');
        } else {
            // Hide loading message
            $('#firewall-msg').text('');

            $.each(data, function(i,d){
                // Generate rows from data
                var rows = ''
                var rows_apps = ''
                var rows_services = ''
                for (var prop in d){
                    if ((d[prop] == '' || d[prop] == null) && d[prop] != "0"){

                        // Do nothing for empty values to blank them
                    } else if(prop == 'globalstate' && d[prop] == 2){
                        $('#firewall-cnt')
                            .text(i18n.t('enabled'))
                            .removeClass('alert-success alert-warning alert-danger alert-info')
                            .addClass('alert-success')
                            .removeAttr('data-mr-badge-pending')
                            .attr('data-mr-badge-from-tab', '1')
                            .css('display', '');
                        rows = rows + '<tr><th>'+esc(i18n.t('firewall.'+prop))+'</th><td>'+esc(i18n.t('firewall.block_all'))+'</td></tr>';
                    } else if(prop == 'globalstate' && d[prop] == 1){
                        $('#firewall-cnt')
                            .text(i18n.t('enabled'))
                            .removeClass('alert-success alert-warning alert-danger alert-info')
                            .addClass('alert-success')
                            .removeAttr('data-mr-badge-pending')
                            .attr('data-mr-badge-from-tab', '1')
                            .css('display', '');
                        rows = rows + '<tr><th>'+esc(i18n.t('firewall.'+prop))+'</th><td>'+esc(i18n.t('firewall.limit'))+'</td></tr>';
                    } else if(prop == 'globalstate' && d[prop] == 0){
                        $('#firewall-cnt')
                            .text(i18n.t('disabled'))
                            .removeClass('alert-success alert-warning alert-danger alert-info')
                            .addClass('alert-danger')
                            .removeAttr('data-mr-badge-pending')
                            .attr('data-mr-badge-from-tab', '1')
                            .css('display', '');
                        rows = rows + '<tr><th>'+esc(i18n.t('firewall.'+prop))+'</th><td>'+esc(i18n.t('firewall.allow_all'))+'</td></tr>';

                    } else if((prop == 'firewallunload' || prop == 'allowdownloadsignedenabled' || prop == 'allowsignedenabled') && d[prop] == 1){
                        rows = rows + '<tr><th>'+esc(i18n.t('firewall.'+prop))+'</th><td>'+esc(i18n.t('yes'))+'</td></tr>';
                    } else if((prop == 'firewallunload' || prop == 'allowdownloadsignedenabled' || prop == 'allowsignedenabled') && d[prop] == 0){
                        rows = rows + '<tr><th>'+esc(i18n.t('firewall.'+prop))+'</th><td>'+esc(i18n.t('no'))+'</td></tr>';

                    } else if((prop == 'loggingenabled' || prop == 'stealthenabled') && d[prop] == 1){
                        rows = rows + '<tr><th>'+esc(i18n.t('firewall.'+prop))+'</th><td>'+esc(i18n.t('enabled'))+'</td></tr>';
                    } else if((prop == 'loggingenabled' || prop == 'stealthenabled') && d[prop] == 0){
                        rows = rows + '<tr><th>'+esc(i18n.t('firewall.'+prop))+'</th><td>'+esc(i18n.t('disabled'))+'</td></tr>';

                    // Else if build out the applications table
                    } else if(prop == "applications"){
                        var apps_data = safeJsonParse(d['applications']);
                        if (!apps_data || typeof apps_data !== 'object') {
                            continue;
                        }
                        rows_apps = '<tr><th>'+esc(i18n.t('firewall.bundle_id'))+'</th><th>'+esc(i18n.t('firewall.globalstate'))+'</th></tr>'
                        $.each(apps_data, function(i,d){
                            var bundle_id = esc(i)
                            var app_state
                            if (d == 0){
                                app_state = esc(i18n.t('firewall.block_all'))
                            } else if (d == 1){
                                app_state = esc(i18n.t('firewall.allow_all'))
                            } else if (d == 2){
                                app_state = esc(i18n.t('firewall.limit'))
                            } else {
                                app_state = esc(d)
                            }

                            // Generate rows from data
                            rows_apps = rows_apps + '<tr><td>'+bundle_id+'</td><td>'+app_state+'</td></tr>';
                        })

                    // Else if build out the services table
                    } else if(prop == "services"){
                        var services_data = safeJsonParse(d['services']);
                        if (!services_data || typeof services_data !== 'object') {
                            continue;
                        }
                        rows_services = '<tr><th>'+esc(i18n.t('firewall.service'))+'</th><th>'+esc(i18n.t('firewall.globalstate'))+'</th></tr>'
                        $.each(services_data, function(i,d){
                            var service = esc(i)
                            var service_state
                            if (d == 0){
                                service_state = esc(i18n.t('firewall.block_all'))
                            } else if (d == 1){
                                service_state = esc(i18n.t('firewall.allow_all'))
                            } else if (d == 2){
                                service_state = esc(i18n.t('firewall.limit'))
                            } else {
                                service_state = esc(d)
                            }

                            // Generate rows from data
                            rows_services = rows_services + '<tr><td>'+service+'</td><td>'+service_state+'</td></tr>';
                        })

                    } else {
                        rows = rows + '<tr><th>'+esc(i18n.t('firewall.'+prop))+'</th><td>'+esc(d[prop])+'</td></tr>';
                    }
                }
                $('#firewall-tab')
                    .append($('<div style="max-width:575px;">')
                        .append($('<table>')
                            .addClass('table table-striped table-condensed')
                            .append($('<tbody>')
                                .append(rows))))

                if (rows_services !== ''){
                    $('#firewall-tab')
                        .append($('<h4>')
                            .append($('<i>')
                                .addClass('fa fa-legal'))
                            .append(" "+i18n.t('firewall.services')))
                        .append($('<div style="max-width:475px;">')
                            .append($('<table>')
                                .addClass('table table-striped table-condensed')
                                .append($('<tbody>')
                                    .append(rows_services))))
                }

                if (rows_apps !== ''){
                    $('#firewall-tab')
                        .append($('<h4>')
                            .append($('<i>')
                                .addClass('fa fa-hand-paper-o'))
                            .append(" "+i18n.t('firewall.applications')))
                        .append($('<div style="max-width:575px;">')
                            .append($('<table>')
                                .addClass('table table-striped table-condensed')
                                .append($('<tbody>')
                                    .append(rows_apps))))
                }
            })
        }
    }).fail(function() {
        // Fail ≠ disabled: show ? so transient errors don't wipe a good prefetch.
        $('#firewall-msg').text(i18n.t('error.loading'));
        showFwUnknownBadge();
    });
});
</script>
